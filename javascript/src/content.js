// Content-sync receiver — profiles/content-sync.md §4.1.
//
// Canonical implementation: python/rrcp/content.py. Parses
// `#!`-delimited batch streams (the file-sync §6.2 convention) and
// applies slot, event, item, and article records into a client-side
// content store. The store is plain text under the content root,
// mirroring the gateway's §1 layout: clients never mount the gateway's
// store — they materialize received records here. All filesystem access
// goes through the injectable FS adapter (src/fs/node.js), so the store
// also runs in browsers.
//
// Structural-only interpretation (§6): the receiver parses block
// headers and the minimal ndb fields it needs (`rev=`, `cursor=`);
// record payloads are stored verbatim. Rendered views are the client
// host's job.

import { sha256Hex } from "./sha256.js";
import { dirnamePath, joinPath } from "./paths.js";
import { nodeFs } from "./fs/node.js";

const DECODER = new TextDecoder();
const ENCODER = new TextEncoder();

/** Matches a block header line: `#! <kind> <length>[ key=value ...]`. */
const BLOCK_HEADER_RE = /^#! ([a-z]+) (\d+)(?: (.*))?$/;

/** Matches one `key=value` header field token. */
const FIELD_RE = /([a-z0-9_]+)=(\S+)/g;

/** Matches the `rev=` line of an ndb file. */
const NDB_REV_RE = /^rev=(\d+)$/m;

/**
 * Per-block application outcomes: `applied` (stored), `stale` (an older
 * revision/cursor than what the store already holds), `invalid` (a
 * malformed record — dropped alone per the Dacar §11.2.4 batch
 * precedent, but counted separately from stale in the stats).
 */
export const APPLIED = "applied";
export const STALE = "stale";
export const INVALID = "invalid";

const PLURAL = { slot: "slots", event: "events", item: "items", article: "articles" };

/** One `#!`-delimited record from a batch stream. */
export class BatchBlock {
  /**
   * @param {string} kind
   * @param {Record<string, string>} fields the header's key=value pairs
   * @param {Uint8Array} payload the record's raw bytes
   * @param {string|null} sha256
   */
  constructor(kind, fields, payload, sha256) {
    this.kind = kind;
    this.fields = fields;
    this.payload = payload;
    this.sha256 = sha256;
  }
}

/** The batch stream violates the §4.1 framing. */
export class BatchParseError extends Error {}

/**
 * Parse a batch stream into `{ blocks, refs }`. `refs` is the trailing
 * reference manifest as `[slot, urlHash]` pairs (§3.4). Throws
 * {@link BatchParseError} on framing violations or a sha256 mismatch.
 * Byte-oriented like the canonical parser: block payloads are
 * length-delimited and may contain newlines of their own.
 *
 * @param {Uint8Array} payload
 * @returns {{ blocks: BatchBlock[], refs: Array<[string, string]> }}
 */
export function parseBatch(payload) {
  const blocks = [];
  const refs = [];
  let seenRefs = false;
  let position = 0;
  while (position < payload.length) {
    let lineEnd = payload.indexOf(0x0a, position); // b"\n"
    if (lineEnd === -1) lineEnd = payload.length;
    const line = DECODER.decode(payload.subarray(position, lineEnd)).trim();
    position = lineEnd < payload.length ? lineEnd + 1 : payload.length;
    if (!line) continue;
    if (line.startsWith("refs=")) {
      seenRefs = true;
      for (const token of line.slice("refs=".length).split(/\s+/)) {
        if (!token) continue;
        const colon = token.indexOf(":");
        if (colon === -1) throw new BatchParseError(`malformed ref entry: ${JSON.stringify(token)}`);
        refs.push([token.slice(0, colon), token.slice(colon + 1)]);
      }
      continue;
    }
    if (seenRefs && /^[a-z0-9-]+:[0-9a-f]{16}$/.test(line)) {
      // newline-continued refs entries (§4.1): bare slot:hash pairs
      const colon = line.indexOf(":");
      refs.push([line.slice(0, colon), line.slice(colon + 1)]);
      continue;
    }
    const match = BLOCK_HEADER_RE.exec(line);
    if (!match) {
      throw new BatchParseError(`unparseable batch line: ${JSON.stringify(line.slice(0, 60))}`);
    }
    const kind = match[1];
    const length = parseInt(match[2], 10);
    /** @type {Record<string, string>} */
    const fields = {};
    for (const [, key, value] of (match[3] ?? "").matchAll(FIELD_RE)) {
      fields[key] = value;
    }
    const blockPayload = payload.subarray(position, position + length);
    if (blockPayload.length < length) {
      throw new BatchParseError(
        `truncated ${kind} block: declared ${length}, got ${blockPayload.length}`,
      );
    }
    position += length;
    const expected = fields.sha256 ?? null;
    if (expected) {
      if (sha256Hex(blockPayload) !== expected) {
        throw new BatchParseError(`${kind} block sha256 mismatch`);
      }
    }
    blocks.push(new BatchBlock(kind, fields, blockPayload, expected));
  }
  return { blocks, refs };
}

/**
 * Client-side materialized content store (profiles/content-sync.md §1).
 * Layout under `root`: `slots/` (replace), `events/` (ttl),
 * `items/<slot>/` (append), `web/<urlHash>/` (the article pool), and
 * `state/` (cursors, refs).
 */
export class ContentStore {
  /**
   * @param {string} root
   * @param {{ fs?: import('./fs/node.js').FS, now?: number|(() => number) }} [options]
   */
  constructor(root, { fs = nodeFs, now } = {}) {
    this.root = root;
    this.fs = fs;
    this._now = now;
  }

  /** @returns {number} */
  _time() {
    if (this._now === undefined || this._now === null) return Math.trunc(Date.now() / 1000);
    if (typeof this._now === "function") return Math.trunc(this._now());
    return Math.trunc(this._now);
  }

  /**
   * Apply one batch; returns a stats dict. Stats: `slots`, `events`,
   * `items`, `articles` (applied counts), `stale` (skipped: older
   * rev/cursor), `invalid` (malformed records, dropped alone), `refs`
   * (the reference pairs reconciled).
   *
   * @param {Uint8Array} payload
   * @returns {Promise<Record<string, number>>}
   */
  async applyBatch(payload) {
    const { blocks, refs } = parseBatch(payload);
    const stats = { slots: 0, events: 0, items: 0, articles: 0, stale: 0, invalid: 0, refs: refs.length };
    for (const block of blocks) {
      let outcome;
      if (block.kind === "slot") outcome = await this._applySlot(block);
      else if (block.kind === "event") outcome = await this._applyEvent(block);
      else if (block.kind === "item") outcome = await this._applyItem(block);
      else if (block.kind === "article") outcome = await this._applyArticle(block);
      else continue; // unknown kinds are skipped (forward compat)
      if (outcome === APPLIED) stats[PLURAL[block.kind]] += 1;
      else stats[outcome] += 1;
    }
    if (refs.length) await this._reconcileRefs(refs);
    return stats;
  }

  /** Replace-class: store only when the revision is strictly newer. */
  async _applySlot(block) {
    const name = block.fields.name;
    const rev = block.fields.rev;
    if (!name || rev === undefined || !/^\d+$/.test(rev)) return INVALID;
    const path = joinPath(this.root, "slots", `${name}.ndb`);
    const current = await _readNdbRev(this.fs, path);
    if (current !== null && parseInt(rev, 10) <= current) return STALE;
    await _atomicWrite(this.fs, path, block.payload);
    return APPLIED;
  }

  /** Ttl-class: one file per canonical event id; overwrite on update. */
  async _applyEvent(block) {
    const eventId = block.fields.id;
    if (!eventId || !/^[A-Za-z0-9_-]+$/.test(eventId)) return INVALID;
    await _atomicWrite(this.fs, joinPath(this.root, "events", `${eventId}.ndb`), block.payload);
    return APPLIED;
  }

  /** Append-class: dedup by the slot's monotonic cursor. */
  async _applyItem(block) {
    const slot = block.fields.slot;
    const cursor = block.fields.cursor;
    if (!slot || cursor === undefined || !/^\d+$/.test(cursor) || !/^[A-Za-z0-9-]+$/.test(slot)) {
      return INVALID;
    }
    const cursors = joinPath(this.root, "state", "cursors.ndb");
    const current = await _readKey(this.fs, cursors, `cursor:${slot}`);
    if (current !== null && parseInt(cursor, 10) <= parseInt(current, 10)) return STALE;
    await _atomicWrite(this.fs, joinPath(this.root, "items", slot, `${cursor}.ndb`), block.payload);
    await _writeKey(this.fs, cursors, `cursor:${slot}`, cursor);
    return APPLIED;
  }

  /** Replace-class pool object: store only when the revision is newer. */
  async _applyArticle(block) {
    const urlHash = block.fields.url_hash;
    const rev = block.fields.rev;
    if (!urlHash || rev === undefined || !/^\d+$/.test(rev) || !/^[0-9a-f]{16}$/.test(urlHash)) {
      return INVALID;
    }
    const directory = joinPath(this.root, "web", urlHash);
    const metaPath = joinPath(directory, "meta.ndb");
    const current = await _readNdbRev(this.fs, metaPath);
    if (current !== null && parseInt(rev, 10) <= current) return STALE;
    await _atomicWrite(this.fs, joinPath(directory, "body.md"), block.payload);
    const sha = block.sha256 ?? sha256Hex(block.payload);
    await _atomicWrite(
      this.fs,
      metaPath,
      ENCODER.encode(
        `url_hash=${urlHash}\nrev=${rev}\npayload_sha256=${sha}\nupdated=${this._time()}\n`,
      ),
    );
    return APPLIED;
  }

  /**
   * Record the batch's retained pool references (§3.4). The client-side
   * GC consumes this file; here it is a plain TSV of `slot<TAB>urlHash`
   * pairs, rewritten wholesale per batch.
   */
  async _reconcileRefs(refs) {
    const lines = refs.map(([slot, urlHash]) => `${slot}\t${urlHash}\n`).join("");
    await _atomicWrite(this.fs, joinPath(this.root, "state", "refs.tsv"), ENCODER.encode(lines));
  }
}

/**
 * @param {import('./fs/node.js').FS} fs
 * @param {string} path
 * @returns {Promise<number|null>} the `rev=` value, or null when absent/corrupt
 */
async function _readNdbRev(fs, path) {
  let data;
  try {
    data = await fs.readFile(path);
  } catch {
    return null;
  }
  const match = NDB_REV_RE.exec(DECODER.decode(data));
  return match ? parseInt(match[1], 10) : null;
}

/**
 * @param {import('./fs/node.js').FS} fs
 * @param {string} path
 * @param {Uint8Array} data
 */
async function _atomicWrite(fs, path, data) {
  const staging = `${path}.tmp`;
  await fs.mkdir(dirnamePath(path), { recursive: true });
  await fs.writeFile(staging, data);
  await fs.rename(staging, path);
}

/**
 * @param {import('./fs/node.js').FS} fs
 * @param {string} path
 * @param {string} key
 * @returns {Promise<string|null>} the value of one `key=value` line, or null
 */
async function _readKey(fs, path, key) {
  let data;
  try {
    data = await fs.readFile(path);
  } catch {
    return null;
  }
  for (const line of DECODER.decode(data).split("\n")) {
    if (line.startsWith(`${key}=`)) return line.slice(key.length + 1).trim();
  }
  return null;
}

/**
 * Append-or-replace one `key=value` line in an ndb file.
 *
 * @param {import('./fs/node.js').FS} fs
 * @param {string} path
 * @param {string} key
 * @param {string} value
 */
async function _writeKey(fs, path, key, value) {
  /** @type {string[]} */
  let lines = [];
  try {
    lines = DECODER.decode(await fs.readFile(path))
      .split("\n")
      .filter((line) => line && !line.startsWith(`${key}=`));
  } catch {
    // absent file: start fresh
  }
  lines.push(`${key}=${value}`);
  await _atomicWrite(fs, path, ENCODER.encode(`${lines.join("\n")}\n`));
}
