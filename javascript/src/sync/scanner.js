// Share scanner — SPEC.md §6.1.
//
// Canonical implementation: python/rrcp/sync/scanner.py. Walks a share's
// local root, hashes files, and updates the share index. Syncthing
// coexistence paths and the RRCP staging directory are always ignored;
// content changes (SHA-256 or size) bump version vectors, deletions
// become tombstones, and files over max_file_bytes are skipped.

import { joinPath } from "../paths.js";
import { sha256Hex } from "../sha256.js";
import { EMPTY_SHA256 } from "./index.js";

/** Patterns never synced, matching basenames or relative paths (§6.1). */
export const MANDATORY_IGNORE = [
  ".rrcp-tmp",
  ".stfolder",
  ".stversions",
  ".syncthing.*.tmp",
];

/**
 * Outcome of one scanner pass over a share root.
 */
export class ScanResult {
  /** @param {import('./index.js').FileEntry[]} changed @param {string[]} skipped */
  constructor(changed, skipped) {
    this.changed = changed; // entries whose version vector was bumped
    this.skipped = skipped; // paths excluded (too large)
  }
}

/**
 * Convert an fnmatch-style glob to a RegExp.
 *
 * @param {string} pattern
 * @returns {RegExp}
 */
function globToRegex(pattern) {
  const escaped = pattern
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*/g, ".*")
    .replace(/\?/g, ".");
  return new RegExp(`^${escaped}$`);
}

/**
 * @param {string} relpath
 * @param {string[]} patterns
 * @returns {boolean}
 */
export function isIgnored(relpath, patterns) {
  const name = relpath.slice(relpath.lastIndexOf("/") + 1);
  for (const pattern of [...patterns, ...MANDATORY_IGNORE]) {
    const regex = globToRegex(pattern);
    if (regex.test(name) || regex.test(relpath)) {
      return true;
    }
  }
  return false;
}

/**
 * Return the SHA-256 hex digest of the file at `full`.
 *
 * @param {import('../fs/node.js').FS} fs
 * @param {string} full
 * @returns {Promise<string>}
 */
export function hashFile(fs, full) {
  return fs.readFile(full).then((data) => sha256Hex(data));
}

/** @param {number} now @returns {number} */
function resolveNow(now) {
  if (now === null || now === undefined) return Math.trunc(Date.now() / 1000);
  if (typeof now === "function") return Math.trunc(now());
  return Math.trunc(now);
}

/** Walks `root` against `index`; mutates the index in place. */
export class ShareScanner {
  /**
   * @param {import('./index.js').SyncIndex} index
   * @param {string} root
   * @param {import('../fs/node.js').FS} fs
   * @param {number|(() => number)} [now]
   */
  constructor(index, root, fs, now) {
    this.index = index;
    this.root = root;
    this.fs = fs;
    this._now = now;
  }

  /** @returns {Promise<ScanResult>} */
  async scan() {
    const changed = [];
    const skipped = [];
    /** @type {Set<string>} */
    const seen = new Set();
    await this._walk("", seen, changed, skipped);
    for (const path of Object.keys(this.index.entries).sort()) {
      const entry = this.index.entries[path];
      if (entry.deleted || seen.has(path)) continue;
      const tombstone = this.index.bumpEntry(path, {
        sha256: EMPTY_SHA256,
        mtime: resolveNow(this._now),
        size: 0,
        deleted: true,
      });
      changed.push(tombstone);
    }
    return new ScanResult(changed, skipped);
  }

  /**
   * @param {string} relDir
   * @param {Set<string>} seen
   * @param {import('./index.js').FileEntry[]} changed
   * @param {string[]} skipped
   */
  async _walk(relDir, seen, changed, skipped) {
    const directory = relDir ? joinPath(this.root, relDir) : this.root;
    const names = (await this.fs.readdir(directory)).slice().sort();
    for (const name of names) {
      const rel = relDir ? `${relDir}/${name}` : name;
      const full = joinPath(this.root, rel);
      let stats;
      try {
        stats = await this.fs.stat(full);
      } catch {
        continue;
      }
      if (stats.isDirectory()) {
        if (isIgnored(rel, this.index.ignore)) continue;
        await this._walk(rel, seen, changed, skipped);
        continue;
      }
      if (isIgnored(rel, this.index.ignore)) continue;
      if (this.fs.lstat) {
        // §8: a symlinked file would be read (and its target exfiltrated
        // into the manifest) or replaced on write; never version symlinks
        const links = await this.fs.lstat(full).catch(() => null);
        if (links?.isSymbolicLink?.()) continue;
      }
      if (stats.size > this.index.maxFileBytes) {
        skipped.push(rel);
        continue;
      }
      const digest = await hashFile(this.fs, full);
      const mtime =
        stats.mtimeMs !== undefined
          ? Math.trunc(stats.mtimeMs / 1000)
          : resolveNow(this._now);
      let entry = this.index.entries[rel];
      if (entry === undefined || entry.deleted) {
        entry = this.index.bumpEntry(rel, {
          sha256: digest,
          mtime,
          size: stats.size,
        });
        changed.push(entry);
      } else if (entry.sha256 !== digest || entry.size !== stats.size) {
        entry = this.index.bumpEntry(rel, {
          sha256: digest,
          mtime,
          size: stats.size,
        });
        changed.push(entry);
      } else {
        entry.mtime = mtime;
      }
      seen.add(rel);
    }
  }
}
