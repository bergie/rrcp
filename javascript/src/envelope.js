// Envelope wire format for `.rrcp` bundle files — SPEC.md §3.
//
// An envelope is an ASCII ndb-style header block, a blank line (`\n\n`),
// and an optional binary payload body. Reticulum Link and Resource
// transport provide encryption and integrity over active links, so the
// header stays inspectable at rest while the `cap` field carries the
// cryptographic provenance token.
//
// This codec is browser-portable: byte handling uses plain Uint8Array
// operations and hashing goes through the in-tree synchronous SHA-256.

import { isValidGrade } from "./grades.js";
import { sha256Hex } from "./sha256.js";

/** Wire protocol version (SPEC.md §3.1 `v`). */
export const PROTOCOL_VERSION = 1;

/** Header fields in canonical serialization order (SPEC.md §3.1). */
export const FIELD_ORDER = [
  "v",
  "id",
  "grade",
  "src",
  "dst",
  "via",
  "created",
  "ttl",
  "flags",
  "cmd",
  "args",
  "sha256",
  "cap",
];

/**
 * Fields every envelope must carry. `sha256` is required only when the
 * payload is non-empty (SPEC.md §3.1).
 */
export const REQUIRED_FIELDS = [
  "v",
  "id",
  "grade",
  "src",
  "dst",
  "created",
  "ttl",
  "cmd",
  "cap",
];

/** DTN flags (SPEC.md §3.1 `flags`). */
export const KNOWN_FLAGS = new Set(["custody", "report-deliv", "report-del"]);

const ID_RE = /^[0-9a-f]{8}$/;
const HASH32_RE = /^[0-9a-f]{32}$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const UINT_RE = /^[0-9]+$/;
const ASCII_RE = /^[\x20-\x7e]*$/;
// Command names are lowercase hyphenated tokens (`sync-delta`,
// `rss-fetch`, `rrcp-ccs`). Restricting the charset keeps handler
// allowlists unambiguous and audit-log fields space-free.
const CMD_RE = /^[0-9a-z][0-9a-z-]*$/;

/** An `.rrcp` envelope is malformed or fails validation. */
export class EnvelopeError extends Error {}

const ENCODER = new TextEncoder();

/**
 * Upper bound on ingestible envelope size (header + payload). This is a
 * hostile-input guard, not the bearer's `max_bytes` policy (§4.1): a
 * peer pushing a multi-gigabyte envelope must not be able to exhaust
 * memory or disk on a receiver. Generous enough for any legitimate
 * bundled sync-delta.
 */
export const MAX_ENVELOPE_BYTES = 16 * 1024 * 1024;

/**
 * A parsed or to-be-serialized RRCP job envelope.
 *
 * `fields` holds the known header fields, `extras` any unknown `key=value`
 * pairs (preserved verbatim for forward compatibility), and `payload` the
 * binary body after the blank separator line.
 */
export class Envelope {
  /**
   * @param {Record<string, string>} fields
   * @param {Uint8Array} [payload]
   * @param {Record<string, string>} [extras]
   */
  constructor(fields, payload = new Uint8Array(0), extras = {}) {
    this.fields = { ...fields };
    this.extras = { ...extras };
    this.payload = payload;
  }

  /** @returns {string} */
  get id() {
    return this.fields.id;
  }

  /** @returns {string} */
  get grade() {
    return this.fields.grade;
  }

  /** @returns {string} */
  get cmd() {
    return this.fields.cmd;
  }

  /** @returns {number} */
  get created() {
    return Number(this.fields.created);
  }

  /** @returns {number} */
  get ttl() {
    return Number(this.fields.ttl);
  }

  /** @returns {string[]} */
  get flags() {
    return (this.fields.flags || "").split(",").filter((flag) => flag);
  }

  /** @param {string} flag @returns {boolean} */
  hasFlag(flag) {
    return this.flags.includes(flag);
  }

  /**
   * Return true once `now` is past `created + ttl` (SPEC.md §3.1).
   *
   * @param {number} now
   * @returns {boolean}
   */
  expired(now) {
    return now > this.created + this.ttl;
  }

  /** @returns {string} Spool filename per the §2.1 convention. */
  get filename() {
    return `${this.grade}-${this.created.toString(16).padStart(8, "0")}-${this.id}.rrcp`;
  }

  /** @returns {string} Payload digest hex, empty for a 0-byte payload. */
  sha256() {
    if (!this.payload.length) return "";
    return sha256Hex(this.payload);
  }

  /** @returns {Uint8Array} Full wire representation (header, blank line, payload). */
  serialize() {
    const fields = { ...this.fields, ...this.extras };
    fields.sha256 = this.sha256();

    const lines = [];
    const emitted = new Set();
    for (const key of FIELD_ORDER) {
      const value = fields[key];
      if (key === "sha256" && !value) continue;
      if (value === undefined || value === null) continue;
      validateHeaderValue(key, value);
      lines.push(`${key}=${value}`);
      emitted.add(key);
    }
    for (const [key, value] of Object.entries(fields)) {
      if (emitted.has(key) || key === "sha256") continue;
      validateHeaderValue(key, value);
      lines.push(`${key}=${value}`);
    }

    const header = ENCODER.encode(lines.join("\n"));
    const wire = new Uint8Array(header.length + 2 + this.payload.length);
    wire.set(header, 0);
    wire.set([0x0a, 0x0a], header.length);
    wire.set(this.payload, header.length + 2);
    return wire;
  }
}

/**
 * @param {string} key
 * @param {string} value
 */
function validateHeaderValue(key, value) {
  if (typeof value !== "string") {
    throw new EnvelopeError(`header field ${key} must be a string`);
  }
  if (!ASCII_RE.test(value)) {
    throw new EnvelopeError(`header field ${key} must be printable ASCII`);
  }
}

/**
 * Parse an `.rrcp` envelope, verifying payload integrity. Throws
 * {@link EnvelopeError} on malformed headers, missing required fields, or
 * a `sha256` digest that does not match the payload.
 *
 * @param {Uint8Array} data
 * @returns {Envelope}
 */
export function parse(data) {
  if (typeof data === "string") {
    throw new EnvelopeError("envelope data must be bytes");
  }
  const bytes = data instanceof Uint8Array ? data : Uint8Array.from(data);

  // locate the \n\n separator between header block and payload
  let sep = -1;
  for (let i = 0; i + 1 < bytes.length; i++) {
    if (bytes[i] === 0x0a && bytes[i + 1] === 0x0a) {
      sep = i;
      break;
    }
  }
  const headerBlob = sep === -1 ? bytes : bytes.subarray(0, sep);
  const payload = sep === -1 ? new Uint8Array(0) : bytes.subarray(sep + 2);

  // header bytes are ASCII (validated below); decode byte-per-byte so
  // no platform decoder can reinterpret high bytes before the check
  let headerText = "";
  for (const byte of headerBlob) headerText += String.fromCharCode(byte);

  /** @type {Record<string, string>} */
  const fields = {};
  /** @type {Record<string, string>} */
  const extras = {};
  for (const rawLine of headerText.split("\n")) {
    if (!rawLine) continue;
    if (!ASCII_RE.test(rawLine)) {
      throw new EnvelopeError("header must be ASCII");
    }
    const eq = rawLine.indexOf("=");
    if (eq <= 0) {
      throw new EnvelopeError(
        `malformed header line: ${JSON.stringify(rawLine)}`,
      );
    }
    const key = rawLine.slice(0, eq);
    const value = rawLine.slice(eq + 1);
    if (FIELD_ORDER.includes(key)) {
      fields[key] = value;
    } else {
      extras[key] = value;
    }
  }

  for (const key of REQUIRED_FIELDS) {
    if (!fields[key]) {
      throw new EnvelopeError(`missing required field: ${key}`);
    }
  }

  if (fields.v !== String(PROTOCOL_VERSION)) {
    throw new EnvelopeError(
      `unsupported protocol version: ${JSON.stringify(fields.v)}`,
    );
  }
  if (!isValidGrade(fields.grade)) {
    throw new EnvelopeError(`invalid grade: ${JSON.stringify(fields.grade)}`);
  }
  if (!CMD_RE.test(fields.cmd)) {
    throw new EnvelopeError(`malformed cmd: ${JSON.stringify(fields.cmd)}`);
  }
  if (!ID_RE.test(fields.id)) {
    throw new EnvelopeError(`malformed id: ${JSON.stringify(fields.id)}`);
  }
  for (const key of ["src", "dst"]) {
    if (!HASH32_RE.test(fields[key])) {
      throw new EnvelopeError(
        `malformed ${key}: ${JSON.stringify(fields[key])}`,
      );
    }
  }
  for (const key of ["created", "ttl"]) {
    if (!UINT_RE.test(fields[key])) {
      throw new EnvelopeError(
        `malformed ${key}: ${JSON.stringify(fields[key])}`,
      );
    }
  }
  if (Number(fields.created) > 0xffffffff) {
    // §2.1 spool filenames carry the timestamp as 8 hex chars
    throw new EnvelopeError(
      `created exceeds the 8-hex-char range: ${JSON.stringify(fields.created)}`,
    );
  }
  for (const flag of (fields.flags || "").split(",").filter((f) => f)) {
    if (!KNOWN_FLAGS.has(flag)) {
      throw new EnvelopeError(`unknown flag: ${JSON.stringify(flag)}`);
    }
  }

  const envelope = new Envelope(fields, payload, extras);
  const claimed = fields.sha256 || "";
  const actual = envelope.sha256();
  if (payload.length) {
    if (!claimed) {
      throw new EnvelopeError("missing sha256 for non-empty payload");
    }
    if (!SHA256_RE.test(claimed)) {
      throw new EnvelopeError(`malformed sha256: ${JSON.stringify(claimed)}`);
    }
    if (claimed !== actual) {
      throw new EnvelopeError("sha256 does not match payload");
    }
  } else if (claimed) {
    throw new EnvelopeError("sha256 present but payload is empty");
  }
  return envelope;
}
