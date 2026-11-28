// Share index and version vectors — SPEC.md §6.1.
//
// Canonical implementation: python/rrcp/sync/index.py. This port must
// stay byte-for-byte interoperable — cross-language parity is enforced
// by fixtures generated from the Python side (test/parity.test.js).

import { sha256Hex } from "../sha256.js";
import { formatFields, tokenize } from "./fields.js";

/** 42 days (SPEC.md §6.1). */
export const DELETION_HORIZON_SECONDS = 3628800;

/** Default outbound/inbound ignore patterns (§6.1 host coexistence). */
export const DEFAULT_IGNORE = [".*", "*.tmp", "*.sync-conflict-*"];

/** Tombstones carry the empty-string digest: content is gone, format stays uniform. */
export const EMPTY_SHA256 = sha256Hex(new Uint8Array(0));

const UINT_RE = /^[0-9]+$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const NODE_RE = /^[0-9A-Za-z][0-9A-Za-z_-]*$/;
const ENTRY_FIELDS = ["path", "sha256", "mtime", "size", "ver", "deleted"];

/** A share index is malformed. */
export class ShareIndexError extends Error {}

/** Version vector comparison outcomes. */
export const Verdict = Object.freeze({
  EQUAL: "equal",
  NEWER: "newer", // a strictly newer than b
  OLDER: "older", // a strictly older than b
  CONFLICT: "conflict", // incomparable (concurrent modification)
});

/**
 * Parse `tdeck:12,lilleoe:8` into `{ tdeck: 12, lilleoe: 8 }`.
 *
 * @param {string} value
 * @returns {Record<string, number>}
 */
export function parseVer(value) {
  /** @type {Record<string, number>} */
  const vector = {};
  for (const raw of value.split(",")) {
    const pair = raw.trim();
    if (!pair) continue;
    const sep = pair.indexOf(":");
    const node = pair.slice(0, sep);
    const counter = pair.slice(sep + 1);
    if (sep === -1 || !NODE_RE.test(node) || !UINT_RE.test(counter)) {
      throw new ShareIndexError(
        `malformed version vector entry: ${JSON.stringify(pair)}`,
      );
    }
    vector[node] = Number(counter);
  }
  return vector;
}

/**
 * Serialize a version vector, node names sorted for stability.
 *
 * @param {Record<string, number>} vector
 * @returns {string}
 */
export function formatVer(vector) {
  return Object.keys(vector)
    .sort()
    .map((node) => `${node}:${vector[node]}`)
    .join(",");
}

/**
 * Compare two version vectors per SPEC.md §6.2's three-way verdict.
 *
 * @param {Record<string, number>} a
 * @param {Record<string, number>} b
 * @returns {string} one of {@link Verdict}
 */
export function compareVectors(a, b) {
  const aNodes = Object.keys(a);
  const bNodes = Object.keys(b);
  if (
    aNodes.length === bNodes.length &&
    aNodes.every((node) => a[node] === b[node])
  ) {
    return Verdict.EQUAL;
  }
  const aDominates = bNodes.every((node) => (a[node] || 0) >= b[node]);
  const bDominates = aNodes.every((node) => (b[node] || 0) >= a[node]);
  if (aDominates && bDominates) return Verdict.EQUAL;
  if (aDominates) return Verdict.NEWER;
  if (bDominates) return Verdict.OLDER;
  return Verdict.CONFLICT;
}

/** One `path=...` line of the share index. */
export class FileEntry {
  /**
   * @param {string} path
   * @param {string} sha256
   * @param {number} mtime
   * @param {number} size
   * @param {Record<string, number>} ver
   * @param {boolean} [deleted]
   */
  constructor(path, sha256, mtime, size, ver, deleted = false) {
    if (
      !path ||
      path.startsWith("/") ||
      path.split("/").includes("..") ||
      /[\\\n\r\x00]/.test(path)
    ) {
      throw new ShareIndexError(`unsafe share path: ${JSON.stringify(path)}`);
    }
    if (!SHA256_RE.test(sha256)) {
      throw new ShareIndexError(`malformed sha256 for ${JSON.stringify(path)}`);
    }
    this.path = path;
    this.sha256 = sha256;
    this.mtime = Math.trunc(mtime);
    this.size = Math.trunc(size);
    this.ver = { ...ver };
    this.deleted = Boolean(deleted);
  }

  /**
   * @param {string} line
   * @returns {FileEntry}
   */
  static fromLine(line) {
    /** @type {Record<string, string>} */
    const fields = {};
    let pairs;
    try {
      pairs = tokenize(line);
    } catch (error) {
      throw new ShareIndexError(String(error.message || error));
    }
    for (const [key, value] of pairs) {
      if (key in fields) {
        throw new ShareIndexError(
          `malformed index entry: ${JSON.stringify(line)}`,
        );
      }
      fields[key] = value;
    }
    for (const key of ENTRY_FIELDS) {
      if (!(key in fields)) {
        throw new ShareIndexError(
          `index entry missing ${key}: ${JSON.stringify(line)}`,
        );
      }
    }
    if (!UINT_RE.test(fields.mtime) || !UINT_RE.test(fields.size)) {
      throw new ShareIndexError(
        `malformed timestamps in: ${JSON.stringify(line)}`,
      );
    }
    if (fields.deleted !== "0" && fields.deleted !== "1") {
      throw new ShareIndexError(
        `malformed deleted flag in: ${JSON.stringify(line)}`,
      );
    }
    return new FileEntry(
      fields.path,
      fields.sha256,
      Number(fields.mtime),
      Number(fields.size),
      parseVer(fields.ver),
      fields.deleted === "1",
    );
  }

  /** @returns {string} */
  toLine() {
    return formatFields([
      ["path", this.path],
      ["sha256", this.sha256],
      ["mtime", this.mtime],
      ["size", this.size],
      ["ver", formatVer(this.ver)],
      ["deleted", this.deleted ? 1 : 0],
    ]);
  }

  /**
   * Three-way verdict against another entry's version vector.
   *
   * @param {FileEntry} other
   * @returns {string}
   */
  compare(other) {
    return compareVectors(this.ver, other.ver);
  }
}

const HEADER_FIELDS_REQUIRED = ["share", "root", "node"];

/** A parsed share index: header block plus sorted per-file entries. */
export class SyncIndex {
  /**
   * @param {string} share
   * @param {string} root
   * @param {string} node
   * @param {number} [seq]
   * @param {number} [maxFileBytes]
   * @param {string[]} [ignore]
   * @param {Record<string, FileEntry>} [entries]
   */
  constructor(
    share,
    root,
    node,
    seq = 0,
    maxFileBytes = 65536,
    ignore = null,
    entries = {},
  ) {
    if (!NODE_RE.test(node)) {
      throw new ShareIndexError(`malformed node name: ${JSON.stringify(node)}`);
    }
    this.share = share;
    this.root = root;
    this.node = node;
    this.seq = seq;
    this.maxFileBytes = maxFileBytes;
    this.ignore = ignore === null ? [...DEFAULT_IGNORE] : [...ignore];
    this.entries = { ...entries };
  }

  /**
   * Parse an ndb share index.
   *
   * @param {string} text
   * @returns {SyncIndex}
   */
  static parse(text) {
    const sep = text.indexOf("\n\n");
    if (sep === -1) {
      throw new ShareIndexError("share index missing blank line after header");
    }
    const headerBlob = text.slice(0, sep);
    const entryBlob = text.slice(sep + 2);
    /** @type {Record<string, string>} */
    const header = {};
    for (const rawLine of headerBlob.split("\n")) {
      if (!rawLine) continue;
      const eq = rawLine.indexOf("=");
      const key = rawLine.slice(0, eq);
      if (eq <= 0 || !key) {
        throw new ShareIndexError(
          `malformed header line: ${JSON.stringify(rawLine)}`,
        );
      }
      header[key] = rawLine.slice(eq + 1);
    }
    for (const key of HEADER_FIELDS_REQUIRED) {
      if (!header[key]) {
        throw new ShareIndexError(`share index missing ${key}`);
      }
    }
    /** @type {Record<string, FileEntry>} */
    const entries = {};
    for (const rawLine of entryBlob.split("\n")) {
      if (!rawLine) continue;
      const entry = FileEntry.fromLine(rawLine);
      if (entry.path in entries) {
        throw new ShareIndexError(
          `duplicate index path: ${JSON.stringify(entry.path)}`,
        );
      }
      entries[entry.path] = entry;
    }
    const seqRaw = header.seq || "0";
    if (!UINT_RE.test(seqRaw)) {
      throw new ShareIndexError(`malformed seq: ${JSON.stringify(seqRaw)}`);
    }
    const maxRaw = header.max_file_bytes || "65536";
    if (!UINT_RE.test(maxRaw)) {
      throw new ShareIndexError(
        `malformed max_file_bytes: ${JSON.stringify(maxRaw)}`,
      );
    }
    const ignore = (header.ignore || "").split(" ").filter((part) => part);
    return new SyncIndex(
      header.share,
      header.root,
      header.node,
      Number(seqRaw),
      Number(maxRaw),
      ignore.length ? ignore : null,
      entries,
    );
  }

  /** @returns {string} Entries serialize sorted lexicographically. */
  serialize() {
    const lines = [
      `share=${this.share}`,
      `root=${this.root}`,
      `node=${this.node}`,
      `seq=${this.seq}`,
      `max_file_bytes=${this.maxFileBytes}`,
      `ignore=${this.ignore.join(" ")}`,
      "",
    ];
    for (const path of Object.keys(this.entries).sort()) {
      lines.push(this.entries[path].toLine());
    }
    return `${lines.join("\n")}\n`;
  }

  /** @returns {number} */
  bumpSeq() {
    this.seq += 1;
    return this.seq;
  }

  /**
   * Record a local edit: bump this node's counter for `path`. Creates or
   * replaces the entry; a tombstone keeps the previous version vector and
   * increments it so deletions propagate (§6.1).
   *
   * @param {string} path
   * @param {{ sha256?: string, mtime?: number, size?: number, deleted?: boolean }} [update]
   * @returns {FileEntry}
   */
  bumpEntry(path, { sha256 = "", mtime = 0, size = 0, deleted = false } = {}) {
    const existing = this.entries[path];
    const ver = existing ? { ...existing.ver } : {};
    ver[this.node] = (ver[this.node] || 0) + 1;
    const entry = new FileEntry(
      path,
      deleted && !sha256 ? EMPTY_SHA256 : sha256,
      mtime,
      size,
      ver,
      deleted,
    );
    this.entries[path] = entry;
    return entry;
  }

  /**
   * Drop tombstones older than the deletion horizon (§6.1, §9-style GC).
   *
   * @param {number} now
   * @param {number} [horizon]
   * @returns {string[]} pruned paths
   */
  pruneTombstones(now, horizon = DELETION_HORIZON_SECONDS) {
    const expired = Object.keys(this.entries).filter(
      (path) =>
        this.entries[path].deleted && now - this.entries[path].mtime > horizon,
    );
    for (const path of expired) {
      delete this.entries[path];
    }
    return expired;
  }
}
