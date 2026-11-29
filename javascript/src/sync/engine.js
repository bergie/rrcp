// Sync protocol verbs — SPEC.md §6.2.
//
// Canonical implementation: python/rrcp/sync/engine.py. The engine is
// the local half of folder sync for one share: manifest comparison into
// pull/push/conflict decisions, pull replies built from disk, and delta
// application with atomic staging and conflict-loser preservation under
// `<stem>.sync-conflict-<YYYYMMDD>-<HHMMSS>-<node>.<ext>`.
//
// Receiving is not an edit: applying an inbound delta adopts the
// incoming version vector verbatim and never bumps the local counter.
// Deletion tombstones apply only when strictly newer; stale or
// incomparable tombstones never destroy content.

import { dirnamePath, joinPath, splitExt } from "../paths.js";
import { sha256Hex } from "../sha256.js";
import { DeltaError, DeltaReader, DeltaWriter, validateRelPath } from "./delta.js";
import { compareVectors, EMPTY_SHA256, FileEntry, Verdict } from "./index.js";
import { ShareScanner } from "./scanner.js";

const STAGING_DIR = ".rrcp-tmp";

/**
 * Syncthing-compatible conflict filename (§6.2 verb 1).
 *
 * @param {string} path
 * @param {string} node
 * @param {number} now seconds since epoch
 * @returns {string}
 */
export function conflictName(path, node, now) {
  const date = new Date(now * 1000);
  const pad = (n) => String(n).padStart(2, "0");
  const stamp =
    `${date.getUTCFullYear()}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}` +
    `-${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}`;
  const { stem, ext } = splitExt(path);
  return `${stem}.sync-conflict-${stamp}-${node}${ext}`;
}

/**
 * Serialize index entries into a sync-manifest payload (sorted lines).
 *
 * @param {import('./index.js').FileEntry[]} entries
 * @returns {Uint8Array}
 */
export function buildManifest(entries) {
  const lines = [...entries]
    .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))
    .map((entry) => entry.toLine());
  return new TextEncoder().encode(`${lines.join("\n")}\n`);
}

/**
 * Parse a sync-manifest payload into FileEntry values.
 *
 * @param {Uint8Array} payload
 * @returns {import('./index.js').FileEntry[]}
 */
export function parseManifest(payload) {
  const entries = [];
  for (const line of new TextDecoder().decode(payload).split("\n")) {
    if (!line) continue;
    entries.push(FileEntry.fromLine(line));
  }
  return entries;
}

/** Outcome of comparing a remote manifest against the local index. */
export class ManifestDecision {
  /** @param {string[]} pull @param {Uint8Array} delta @param {string[]} conflicts */
  constructor(pull, delta, conflicts) {
    this.pull = pull; // paths to request via sync-pull
    this.delta = delta; // bytes of an outbound sync-delta (local newer)
    this.conflicts = conflicts; // paths with incomparable version vectors
  }
}

/** Outcome of applying one inbound sync-delta. */
export class ApplyResult {
  constructor() {
    this.written = []; // paths written (or version-adopted)
    this.deleted = []; // paths tombstoned by a strictly newer deletion
    this.conflicts = []; // [path, preserved conflict path] pairs
    this.rejected = []; // paths where the local version is newer
  }
}

/** Local sync state machine for one share. */
export class SyncEngine {
  /**
   * @param {import('./index.js').SyncIndex} index
   * @param {string} root
   * @param {import('../fs/node.js').FS} fs
   * @param {number|(() => number)} [now]
   * @param {{ persistPath?: string|null }} [options] when set, `persist()`
   *        atomically writes the index to this path after changes (the
   *        daemon reloads it on boot so restarts don't re-version files)
   */
  constructor(index, root, fs, now, { persistPath = null } = {}) {
    this.index = index;
    this.root = root;
    this.fs = fs;
    this.scanner = new ShareScanner(index, root, fs, now);
    this._now = now;
    this.persistPath = persistPath;
  }

  /**
   * Atomically write the index to `persistPath`, when configured
   * (mirrors python/rrcp/sync/engine.py persist).
   *
   * @returns {Promise<void>}
   */
  async persist() {
    if (this.persistPath === null) return;
    const data = new TextEncoder().encode(this.index.serialize());
    const staging = `${this.persistPath}.tmp`;
    await this.fs.writeFile(staging, data);
    await this.fs.rename(staging, this.persistPath);
  }

  /** @returns {Promise<ScanResult>} */
  scan() {
    return this.scanner.scan();
  }

  /** @returns {Uint8Array} The sync-manifest payload: sorted index lines. */
  manifestPayload() {
    return buildManifest(Object.values(this.index.entries));
  }

  /**
   * Compare a remote manifest and decide pulls, pushes, conflicts.
   *
   * @param {Uint8Array} payload
   * @returns {Promise<ManifestDecision>}
   */
  async receiveManifest(payload) {
    const pull = [];
    const conflicts = [];
    const writer = new DeltaWriter();
    for (const entry of parseManifest(payload)) {
      const local = this.index.entries[entry.path];
      if (local === undefined) {
        if (!entry.deleted) pull.push(entry.path);
        continue;
      }
      const verdict = local.compare(entry);
      if (verdict === Verdict.EQUAL) {
        if (local.sha256 !== entry.sha256 || local.deleted !== entry.deleted) {
          // same history but divergent content: resolve as conflict
          conflicts.push(entry.path);
          if (!entry.deleted && !local.deleted) pull.push(entry.path);
        }
        continue;
      }
      if (verdict === Verdict.NEWER) {
        await this._stagePush(writer, local);
      } else if (verdict === Verdict.OLDER) {
        // remote will push its delta; only request when it may not
        if (!entry.deleted && entry.sha256 !== local.sha256)
          pull.push(entry.path);
      } else {
        conflicts.push(entry.path);
        if (!entry.deleted && !local.deleted && entry.sha256 !== local.sha256) {
          pull.push(entry.path);
        }
      }
    }
    return new ManifestDecision(pull, writer.getvalue(), conflicts);
  }

  /**
   * Add a locally-newer entry to an outbound delta batch.
   *
   * @param {DeltaWriter} writer
   * @param {import('./index.js').FileEntry} local
   */
  async _stagePush(writer, local) {
    if (local.deleted) {
      writer.addDeletion(local.path, { mtime: local.mtime, ver: local.ver });
      return;
    }
    const full = joinPath(this.root, local.path);
    let data;
    try {
      data = await this.fs.readFile(full);
    } catch {
      // entry says the file exists but it is gone locally: the scanner
      // would have tombstoned it, so nothing to push this round
      return;
    }
    writer.addFile(local.path, data, {
      mtime: local.mtime,
      ver: local.ver,
      sha256: local.sha256,
    });
  }

  /**
   * Build the sync-delta reply containing the requested paths.
   *
   * @param {string[]} paths
   * @returns {Promise<Uint8Array>}
   */
  async buildPullDelta(paths) {
    const writer = new DeltaWriter();
    for (const path of paths) {
      validateRelPath(path);
      const entry = this.index.entries[path];
      if (entry === undefined || entry.deleted) continue;
      const full = joinPath(this.root, path);
      let data;
      try {
        data = await this.fs.readFile(full);
      } catch {
        continue;
      }
      writer.addFile(path, data, {
        mtime: entry.mtime,
        ver: entry.ver,
        sha256: sha256Hex(data),
      });
    }
    return writer.getvalue();
  }

  /**
   * Build a sync-delta carrying the given (e.g. scan-changed) entries.
   *
   * @param {import('./index.js').FileEntry[]} entries
   * @returns {Promise<Uint8Array>}
   */
  async buildPushDelta(entries) {
    const writer = new DeltaWriter();
    for (const entry of entries) {
      await this._stagePush(writer, entry);
    }
    return writer.getvalue();
  }

  /**
   * Apply an inbound sync-delta atomically (§6.1 writer rules).
   *
   * @param {Uint8Array} payload
   * @returns {Promise<ApplyResult>}
   */
  async applyDelta(payload) {
    const result = new ApplyResult();
    const iterator = new DeltaReader(payload).events();
    // manual iteration keeps the §8 single-pass streaming guarantee while
    // awaiting each application
    for (let next = iterator.next(); !next.done; next = iterator.next()) {
      const event = next.value;
      if (event.type === "file") {
        await this._applyFile(event, result);
      } else {
        await this._applyDeletion(event, result);
      }
    }
    return result;
  }

  /**
   * @param {Record<string, any>} event
   * @param {ApplyResult} result
   */
  async _applyFile(event, result) {
    const path = event.path;
    const incomingVer = event.ver;
    const incomingSha = event.sha256;
    const full = joinPath(this.root, path);
    const local = this.index.entries[path];

    if (local !== undefined && !local.deleted) {
      let diskSha = null;
      if (await exists(this.fs, full)) {
        diskSha = sha256Hex(await this.fs.readFile(full));
      }
      if (diskSha === incomingSha) {
        // content already matches; adopt the remote history verbatim
        if (!deepEqualVer(local.ver, incomingVer) || local.deleted) {
          this.index.entries[path] = makeEntry(
            path,
            incomingSha,
            event,
            incomingVer,
            false,
          );
          result.written.push(path);
        }
        return;
      }
      const verdict = compareVectors(local.ver, incomingVer);
      if (verdict === Verdict.NEWER) {
        result.rejected.push(path);
        return;
      }
      if (verdict === Verdict.EQUAL) {
        // same history, different content: keep ours (conflict noted at
        // manifest time), never silently overwrite
        result.rejected.push(path);
        return;
      }
      if (verdict === Verdict.CONFLICT && (await exists(this.fs, full))) {
        const preserved = await this._preserveLoser(full, path);
        result.conflicts.push([path, preserved]);
      }
    } else if (local?.deleted) {
      if (compareVectors(local.ver, incomingVer) === Verdict.NEWER) {
        // our tombstone is strictly newer: the file stays deleted
        result.rejected.push(path);
        return;
      }
    }

    await this._atomicWrite(full, event.data);
    this.index.entries[path] = makeEntry(
      path,
      incomingSha,
      event,
      incomingVer,
      false,
    );
    result.written.push(path);
  }

  /**
   * @param {Record<string, any>} event
   * @param {ApplyResult} result
   */
  async _applyDeletion(event, result) {
    const path = event.path;
    const incomingVer = event.ver;
    const local = this.index.entries[path];
    if (local === undefined) {
      this.index.entries[path] = makeTombstone(path, event, incomingVer);
      result.deleted.push(path);
      return;
    }
    if (compareVectors(local.ver, incomingVer) !== Verdict.OLDER) {
      // stale or incomparable tombstone: never destroy local content
      result.rejected.push(path);
      return;
    }
    const full = joinPath(this.root, path);
    await this._ensureParentWithinRoot(full);
    try {
      await this.fs.unlink(full);
    } catch {
      // file already gone
    }
    this.index.entries[path] = makeTombstone(path, event, incomingVer);
    result.deleted.push(path);
  }

  /**
   * Preserve the local losing file under a conflict name (§6.2).
   *
   * @param {string} full
   * @param {string} path
   * @returns {Promise<string>}
   */
  async _preserveLoser(full, path) {
    await this._ensureParentWithinRoot(full);
    const preserved = conflictName(path, this.index.node, this._time());
    const preservedFull = joinPath(this.root, preserved);
    const dir = dirnamePath(preservedFull);
    if (dir) await this.fs.mkdir(dir, { recursive: true });
    await this.fs.rename(full, preservedFull);
    return preserved;
  }

  /**
   * §8 symlink containment: a write target's parent chain must resolve
   * inside the share root. A symlinked directory component (e.g.
   * `root/link -> /elsewhere`) would otherwise let an inbound delta
   * write — or a tombstone delete — anywhere on the host. The final
   * component is safe: rename()/unlink() operate on the link itself,
   * never through it. No-op on adapters without realpath (browser
   * storages cannot express symlinks).
   *
   * @param {string} full
   * @returns {Promise<void>}
   */
  async _ensureParentWithinRoot(full) {
    if (!this.fs.realpath) return;
    let root;
    try {
      root = await this.fs.realpath(this.root);
    } catch {
      return; // root itself unresolvable: nothing to compare against
    }
    // resolve the deepest existing ancestor of the target's parent (the
    // full parent chain may not exist yet); the remaining components are
    // attacker-validated names (no "..", no separators) appended lexically
    let current = dirnamePath(full) || this.root;
    let suffix = "";
    for (;;) {
      try {
        var real = await this.fs.realpath(current);
        break;
      } catch {
        const parent = dirnamePath(current);
        if (!parent) throw new DeltaError(`unresolvable share path: ${full}`);
        suffix = `/${current.slice(parent.length + 1)}${suffix}`;
        current = parent;
      }
    }
    const realParent = suffix ? `${real}${suffix}` : real;
    const inside =
      realParent === root ||
      realParent.startsWith(`${root}/`) ||
      realParent.startsWith(`${root}\\`);
    if (!inside) {
      throw new DeltaError(`share path escapes the share root: ${full}`);
    }
  }

  /**
   * Stage to `<root>/.rrcp-tmp/<id>` then rename() (§6.1).
   *
   * @param {string} full
   * @param {Uint8Array} data
   */
  async _atomicWrite(full, data) {
    await this._ensureParentWithinRoot(full);
    const directory = dirnamePath(full);
    if (directory) await this.fs.mkdir(directory, { recursive: true });
    const stagingDir = joinPath(this.root, STAGING_DIR);
    await this.fs.mkdir(stagingDir, { recursive: true });
    const staging = joinPath(stagingDir, randomId());
    await this.fs.writeFile(staging, data);
    if (this.fs.sync) {
      await this.fs.sync(staging).catch(() => {});
    }
    await this.fs.rename(staging, full);
  }

  /** @returns {number} */
  _time() {
    if (this._now === null || this._now === undefined)
      return Math.trunc(Date.now() / 1000);
    if (typeof this._now === "function") return Math.trunc(this._now());
    return Math.trunc(this._now);
  }
}

/**
 * @param {string} path
 * @param {string} sha
 * @param {Record<string, any>} event
 * @param {Record<string, number>} ver
 * @param {boolean} deleted
 * @returns {FileEntry}
 */
function makeEntry(path, sha, event, ver, deleted) {
  return new FileEntry(path, sha, event.mtime, event.data.length, ver, deleted);
}

/**
 * @param {string} path
 * @param {Record<string, any>} event
 * @param {Record<string, number>} ver
 * @returns {FileEntry}
 */
function makeTombstone(path, event, ver) {
  return new FileEntry(path, EMPTY_SHA256, event.mtime, 0, ver, true);
}

/**
 * @param {Record<string, number>} a
 * @param {Record<string, number>} b
 * @returns {boolean}
 */
function deepEqualVer(a, b) {
  const aKeys = Object.keys(a);
  const bKeys = Object.keys(b);
  return (
    aKeys.length === bKeys.length && aKeys.every((key) => a[key] === b[key])
  );
}

/** @returns {string} */
function randomId() {
  const uuid = globalThis.crypto.randomUUID();
  return uuid.replace(/-/g, "").slice(0, 8);
}

/**
 * @param {import('../fs/node.js').FS} fs
 * @param {string} path
 * @returns {Promise<boolean>}
 */
async function exists(fs, path) {
  try {
    await fs.stat(path);
    return true;
  } catch {
    return false;
  }
}
