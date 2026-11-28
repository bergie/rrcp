// sync-delta packed file batch codec — SPEC.md §6.2 verb 3.
//
// Canonical implementation: python/rrcp/sync/delta.py. Wire format is
// rnews-inspired `#! rncp-file <byte-length>` / `#! rncp-del` records
// with exact byte framing (no escaping or Base64); the reader makes a
// single pass over the payload, verifying each file's sha256.
//
// This port reads from an in-memory payload with a cursor; the §8
// constant-memory guarantee maps to one header line plus one file
// payload at a time, and a browser variant can wrap the same reader
// over any chunked source.

import { sha256Hex } from "../sha256.js";
import { formatFields, tokenize } from "./fields.js";
import { formatVer, parseVer } from "./index.js";

export const FILE_DIRECTIVE = "rncp-file";
export const DEL_DIRECTIVE = "rncp-del";

/** A sync-delta stream is malformed or fails payload verification. */
export class DeltaError extends Error {}

/**
 * Enforce the §8 path traversal guard for share-relative paths. Spaces
 * and non-ASCII characters are legal (quoted/UTF-8 on the wire);
 * absolute paths, traversal segments, empty segments, line-framing
 * characters, and backslashes are not. Backslashes are rejected because
 * Windows filesystems treat them as separators, so `a\..\..\b` would
 * escape the share root there despite passing the `/` checks.
 *
 * @param {string} path
 */
export function validateRelPath(path) {
  if (
    !path ||
    path.startsWith("/") ||
    path.split("/").some((part) => part === "" || part === "." || part === "..")
  ) {
    throw new DeltaError(`unsafe share path: ${JSON.stringify(path)}`);
  }
  // biome-ignore lint/suspicious/noControlCharactersInRegex: framing characters are exactly what must be rejected in share paths
  if(/[\\\n\r\x00]/.test(path)) {
    throw new DeltaError(
      `share paths must not contain framing characters: ${JSON.stringify(path)}`,
    );
  }
}

/**
 * @param {string} text
 * @returns {{ directive: string, rest: string[] }}
 */
function parseHeader(text) {
  const tokens = text.split(" ");
  if (tokens.length < 2 || tokens[0] !== "#!") {
    throw new DeltaError(`malformed delta header: ${JSON.stringify(text)}`);
  }
  return { directive: tokens[1], rest: tokens.slice(2) };
}

/**
 * @param {string[]} tokens
 * @param {string} line
 * @returns {Record<string, string>}
 */
function parseKv(tokens, _line) {
  /** @type {Record<string, string>} */
  const fields = {};
  let pairs;
  try {
    pairs = tokenize(tokens.join(" "));
  } catch (error) {
    throw new DeltaError(String(error.message || error));
  }
  for (const [key, value] of pairs) {
    if (key in fields) {
      throw new DeltaError(
        `malformed delta header field: duplicate ${JSON.stringify(key)}`,
      );
    }
    fields[key] = value;
  }
  return fields;
}

const ENCODER = new TextEncoder();
const DECODER = new TextDecoder("utf-8");

/** Builds a sync-delta stream with exact byte framing. */
export class DeltaWriter {
  constructor() {
    /** @type {Uint8Array[]} */
    this._parts = [];
  }

  /**
   * Append one `#! rncp-file` record; `data` is raw bytes.
   *
   * @param {string} path
   * @param {Uint8Array} data
   * @param {{ mtime: number, ver: Record<string, number>, sha256?: string }} meta
   */
  addFile(path, data, { mtime, ver, sha256 }) {
    validateRelPath(path);
    const bytes =
      data instanceof Uint8Array ? data : ENCODER.encode(String(data));
    const digest = sha256 || sha256Hex(bytes);
    const body = formatFields([
      ["path", path],
      ["sha256", digest],
      ["mtime", Math.trunc(mtime)],
      ["ver", formatVer(ver)],
    ]);
    const header = `#! ${FILE_DIRECTIVE} ${bytes.length} ${body}\n`;
    this._parts.push(ENCODER.encode(header), bytes);
  }

  /**
   * Append one `#! rncp-del` tombstone record.
   *
   * @param {string} path
   * @param {{ mtime: number, ver: Record<string, number> }} meta
   */
  addDeletion(path, { mtime, ver }) {
    validateRelPath(path);
    const body = formatFields([
      ["path", path],
      ["mtime", Math.trunc(mtime)],
      ["ver", formatVer(ver)],
    ]);
    const header = `#! ${DEL_DIRECTIVE} ${body}\n`;
    this._parts.push(ENCODER.encode(header));
  }

  /** @returns {Uint8Array} */
  getvalue() {
    const total = this._parts.reduce((sum, part) => sum + part.length, 0);
    const out = new Uint8Array(total);
    let offset = 0;
    for (const part of this._parts) {
      out.set(part, offset);
      offset += part.length;
    }
    return out;
  }
}

/** Single-pass reader over a sync-delta payload. */
export class DeltaReader {
  /** @param {Uint8Array} payload */
  constructor(payload) {
    this._payload = payload;
    this._cursor = 0;
  }

  /**
   * @param {number} end
   * @returns {string}
   */
  _line(end) {
    const line = this._payload.subarray(this._cursor, end);
    this._cursor = end + 1;
    return DECODER.decode(line);
  }

  /**
   * Yield `file` and `deletion` events, verifying each payload.
   *
   * @returns {Generator<Record<string, any>>}
   */
  *events() {
    while (this._cursor < this._payload.length) {
      const nl = this._payload.indexOf(0x0a, this._cursor);
      if (nl === -1) {
        throw new DeltaError("unterminated delta header at end of payload");
      }
      const text = this._line(nl);
      if (!text) continue;
      const { directive, rest } = parseHeader(text);
      if (directive === FILE_DIRECTIVE) {
        if (!rest.length || !/^[0-9]+$/.test(rest[0])) {
          throw new DeltaError(
            `missing byte length in delta header: ${JSON.stringify(text)}`,
          );
        }
        yield this._readFile(Number(rest[0]), parseKv(rest.slice(1), text));
      } else if (directive === DEL_DIRECTIVE) {
        yield this._deletion(parseKv(rest, text));
      } else {
        throw new DeltaError(
          `unknown delta directive: ${JSON.stringify(directive)}`,
        );
      }
    }
  }

  /**
   * @param {number} length
   * @param {Record<string, string>} fields
   * @returns {Record<string, any>}
   */
  _readFile(length, fields) {
    for (const key of ["path", "sha256", "mtime", "ver"]) {
      if (!(key in fields)) {
        throw new DeltaError(`${FILE_DIRECTIVE} header missing ${key}`);
      }
    }
    validateRelPath(fields.path);
    if (!/^[0-9]+$/.test(fields.mtime)) {
      throw new DeltaError(`malformed mtime for ${JSON.stringify(fields.path)}`);
    }
    const data = this._payload.subarray(this._cursor, this._cursor + length);
    if (data.length !== length) {
      throw new DeltaError(
        `truncated delta payload for ${JSON.stringify(fields.path)}`,
      );
    }
    this._cursor += length;
    const actual = sha256Hex(data);
    if (actual !== fields.sha256) {
      throw new DeltaError(
        `sha256 mismatch for ${JSON.stringify(fields.path)}`,
      );
    }
    return {
      type: "file",
      path: fields.path,
      sha256: fields.sha256,
      mtime: Number(fields.mtime),
      ver: parseVer(fields.ver),
      data,
    };
  }

  /**
   * @param {Record<string, string>} fields
   * @returns {Record<string, any>}
   */
  _deletion(fields) {
    for (const key of ["path", "mtime", "ver"]) {
      if (!(key in fields)) {
        throw new DeltaError(`${DEL_DIRECTIVE} header missing ${key}`);
      }
    }
    validateRelPath(fields.path);
    if (!/^[0-9]+$/.test(fields.mtime)) {
      throw new DeltaError(`malformed mtime for ${JSON.stringify(fields.path)}`);
    }
    return {
      type: "deletion",
      path: fields.path,
      mtime: Number(fields.mtime),
      ver: parseVer(fields.ver),
    };
  }
}

/**
 * Convenience: read events from a bytes payload.
 *
 * @param {Uint8Array} data
 */
export function iterDelta(data) {
  return new DeltaReader(data).events();
}

/**
 * Convenience: build a delta from an iterable of writer-style events.
 *
 * @param {Array<Record<string, any>>} events
 * @returns {Uint8Array}
 */
export function buildDelta(events) {
  const writer = new DeltaWriter();
  for (const event of events) {
    if (event.type === "file") {
      writer.addFile(event.path, event.data, {
        mtime: event.mtime,
        ver: event.ver,
        sha256: event.sha256,
      });
    } else if (event.type === "deletion") {
      writer.addDeletion(event.path, { mtime: event.mtime, ver: event.ver });
    } else {
      throw new DeltaError(
        `unknown delta event type: ${JSON.stringify(event.type)}`,
      );
    }
  }
  return writer.getvalue();
}
