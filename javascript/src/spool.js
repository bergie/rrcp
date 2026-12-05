// Spool directory architecture — SPEC.md §2.
//
// All state transitions between queue directories use atomic `rename()` on
// the same filesystem: new jobs are staged under `tmp/` and moved into
// place with `rename()`, so a crash never exposes a partially written job.
// `tx/` ordering is plain lexicographical filename order, which the §2.1
// filename convention turns into priority-then-FIFO.
//
// Filesystem access goes through the injectable FS contract
// (`src/fs/node.js`) so the spool also runs in browsers.

import { EnvelopeError, MAX_ENVELOPE_BYTES, parse } from "./envelope.js";
import { nodeFs } from "./fs/node.js";
import { joinPath } from "./paths.js";

const SEEN_RE = /^([0-9a-f]{64}|[0-9a-f]{32}-[0-9a-f]{8})$/;

/** A spool directory operation failed. */
export class SpoolError extends Error {}

/**
 * Replay markers older than this are garbage-collected from `seen/`.
 * Replay protection only needs to outlive any plausible retransmission;
 * 42 days mirrors the tombstone horizon (§6.1).
 */
export const SEEN_HORIZON_SECONDS = 3628800;

/** Spool subdirectories created on init (SPEC.md §2). */
const DIRECTORIES = ["tmp", "tx", "custody", "rx", "seen", "state"];

/** Queue directories holding `.rrcp` job files. */
const QUEUES = ["tx", "custody", "rx"];

/**
 * A crash-safe RRCP spool rooted at `root` (SPEC.md §2).
 *
 * Directory creation happens lazily on first use; await the `ready`
 * property if you need the tree to exist before touching files yourself.
 */
export class Spool {
  /** @type {Promise<void>} */
  #ready;

  /**
   * @param {string} root
   * @param {import('./fs/node.js').FS} [fs]
   */
  constructor(root, fs = nodeFs) {
    this.root = root;
    this.fs = fs;
    this.#ready = Promise.all(
      DIRECTORIES.map((name) =>
        fs.mkdir(joinPath(root, name), { recursive: true }),
      ),
    ).then(() => undefined);
  }

  /** @returns {Promise<void>} Resolves once the spool tree exists. */
  get ready() {
    return this.#ready;
  }

  /**
   * Stage `envelope` under `tmp/` and atomically move it into `tx/`.
   * Returns the queued file path. Throws {@link SpoolError} if a job with
   * the same filename is already queued.
   *
   * @param {import('./envelope.js').Envelope} envelope
   * @returns {Promise<string>}
   */
  async enqueue(envelope) {
    await this.ready;
    const staging = joinPath(this.root, "tmp", envelope.filename);
    const destination = joinPath(this.root, "tx", envelope.filename);
    if (await exists(this.fs, destination)) {
      throw new SpoolError(`job already queued: ${envelope.filename}`);
    }
    await this.writeSynced(staging, envelope.serialize());
    await this.fs.rename(staging, destination);
    await this.syncDir("tx");
    return destination;
  }

  /**
   * Return `{ envelope, path }` pairs from `queue`, priority-then-FIFO.
   * Lexicographical filename order is the spool order (SPEC.md §2.1).
   *
   * @param {'tx'|'custody'|'rx'} [queue]
   * @returns {Promise<Array<{ envelope: import('./envelope.js').Envelope, path: string }>>}
   */
  async jobs(queue = "tx") {
    if (!QUEUES.includes(queue)) {
      throw new SpoolError(`not a job queue: ${queue}`);
    }
    const directory = joinPath(this.root, queue);
    const jobs = [];
    for (const name of (await this.fs.readdir(directory)).slice().sort()) {
      if (!name.endsWith(".rrcp")) continue;
      const path = joinPath(directory, name);
      try {
        jobs.push({ envelope: parse(await this.fs.readFile(path)), path });
      } catch (error) {
        // a concurrent consumer moved/removed the job between listing
        // and read (e.g. a drain racing a caller's poll) — the winner
        // owns the job, the loser just doesn't see it
        if (error?.code === "ENOENT") continue;
        throw error;
      }
    }
    return jobs;
  }

  /**
   * Remove expired `tx/` jobs and return them for disposition reports.
   * A job is expired once `now > created + ttl` (SPEC.md §3.1). The
   * caller decides whether to emit `REPORT_DELETION` based on each
   * returned envelope's `report-del` flag.
   *
   * @param {number} now
   * @returns {Promise<import('./envelope.js').Envelope[]>}
   */
  async purgeExpired(now) {
    const expired = [];
    for (const { envelope, path } of await this.jobs("tx")) {
      if (envelope.expired(now)) {
        await this.fs.unlink(path);
        expired.push(envelope);
      }
    }
    if (expired.length) {
      await this.syncDir("tx");
    }
    return expired;
  }

  /**
   * Parse inbound envelope bytes and atomically move them into `rx/`
   * (§4.1, §4.3 ingest). The payload must parse, pass integrity
   * verification, and fit the ingest bound (§8 resource bounds).
   * Duplicate deliveries overwrite in `rx/` — replay protection happens
   * at dispatch time against `seen/` (§5).
   *
   * @param {Uint8Array} data
   * @returns {Promise<import('./envelope.js').Envelope>}
   */
  async receive(data) {
    if (data.length > MAX_ENVELOPE_BYTES) {
      throw new EnvelopeError(`envelope exceeds ingest bound: ${data.length} bytes`);
    }
    const envelope = parse(data);
    await this.ready;
    const staging = joinPath(this.root, "tmp", envelope.filename);
    await this.writeSynced(staging, data);
    const destination = joinPath(this.root, "rx", envelope.filename);
    await this.fs.rename(staging, destination);
    await this.syncDir("rx");
    return envelope;
  }

  /**
   * Move a transmitted job from `tx/` to `custody/` (SPEC.md §4.2).
   *
   * @param {import('./envelope.js').Envelope} envelope
   * @returns {Promise<string>}
   */
  async toCustody(envelope) {
    await this.ready;
    const source = joinPath(this.root, "tx", envelope.filename);
    if (!(await exists(this.fs, source))) {
      throw new SpoolError(`no such tx/ job: ${envelope.filename}`);
    }
    const destination = joinPath(this.root, "custody", envelope.filename);
    await this.fs.rename(source, destination);
    await this.syncDir("custody");
    return destination;
  }

  /**
   * Copy an unacknowledged `custody/` job back to `tx/` (SPEC.md §4.2).
   * The custody copy is retained until a CCS `accepted` arrives; if the
   * job is already queued again, this is a no-op returning the existing
   * `tx/` path.
   *
   * @param {import('./envelope.js').Envelope} envelope
   * @returns {Promise<string>}
   */
  async retryFromCustody(envelope) {
    await this.ready;
    const source = joinPath(this.root, "custody", envelope.filename);
    if (!(await exists(this.fs, source))) {
      throw new SpoolError(`no such custody/ job: ${envelope.filename}`);
    }
    const data = await this.fs.readFile(source);
    const queued = parse(data);
    const destination = joinPath(this.root, "tx", queued.filename);
    if (await exists(this.fs, destination)) {
      return destination;
    }
    const staging = joinPath(this.root, "tmp", queued.filename);
    await this.writeSynced(staging, data);
    await this.fs.rename(staging, destination);
    await this.syncDir("tx");
    return destination;
  }

  /**
   * Remove `custody/` jobs acknowledged by a CCS (SPEC.md §4.2). Both
   * `accepted` and terminal `rejected` entries clear the queue: retrying
   * a cap-denied or expired job is pointless. The caller is responsible
   * for verifying the ids belong to jobs the CCS sender could have
   * received. Returns the removed job ids.
   *
   * @param {Iterable<string>} jobIds
   * @returns {Promise<string[]>}
   */
  async clearCustody(jobIds) {
    await this.ready;
    const wanted = new Set(jobIds);
    /** @type {string[]} */
    const removed = [];
    for (const { envelope, path } of await this.jobs("custody")) {
      if (wanted.has(envelope.id)) {
        await this.fs.unlink(path);
        removed.push(envelope.id);
      }
    }
    if (removed.length) await this.syncDir("custody");
    return removed;
  }

  /**
   * Requeue `custody/` jobs awaiting acceptance past `timeout` (§4.2).
   * Age is measured by the custody file's mtime — the moment the job
   * entered custody — not by the envelope's `created`, which can be days
   * old by the time it is first transmitted. Re-sending a job calls
   * `toCustody` again, whose atomic rename refreshes the mtime and
   * restarts the retry clock. Returns the retried envelopes.
   *
   * @param {number} now unix seconds
   * @param {number} timeout seconds
   * @returns {Promise<import('./envelope.js').Envelope[]>}
   */
  async retryStaleCustody(now, timeout) {
    await this.ready;
    const directory = joinPath(this.root, "custody");
    /** @type {import('./envelope.js').Envelope[]} */
    const retried = [];
    for (const name of (await this.fs.readdir(directory)).slice().sort()) {
      if (!name.endsWith(".rrcp")) continue;
      const path = joinPath(directory, name);
      const mtimeMs = (await this.fs.stat(path)).mtimeMs;
      if (mtimeMs === undefined) continue;
      if (now - Math.trunc(mtimeMs / 1000) <= timeout) continue;
      const envelope = parse(await this.fs.readFile(path));
      await this.retryFromCustody(envelope);
      retried.push(envelope);
    }
    return retried;
  }

  /**
   * Return true if a replay marker exists in `seen/` (SPEC.md §5).
   *
   * @param {string} marker
   * @returns {Promise<boolean>}
   */
  async hasSeen(marker) {
    validateSeenMarker(marker);
    return exists(this.fs, joinPath(this.root, "seen", marker));
  }

  /**
   * Create a zero-byte `seen/` marker for a committed job. `marker` is
   * the payload `sha256` hex digest, or the alternative `<src>-<id>` form
   * allowed by SPEC.md §5.
   *
   * @param {string} marker
   * @returns {Promise<string>}
   */
  async markSeen(marker) {
    await this.ready;
    validateSeenMarker(marker);
    const path = joinPath(this.root, "seen", marker);
    await this.fs.writeFile(path, new Uint8Array(0));
    return path;
  }

  /**
   * Delete `seen/` markers older than `horizon` (§5 GC). Markers must
   * outlive any plausible retransmission — the longest job TTL plus
   * custody retries — but they otherwise grow without bound. Uses the
   * marker file's mtime; returns the removed names.
   *
   * @param {number} now seconds since epoch
   * @param {number} [horizon]
   * @returns {Promise<string[]>}
   */
  async pruneSeen(now, horizon = SEEN_HORIZON_SECONDS) {
    await this.ready;
    const seenDir = joinPath(this.root, "seen");
    const expired = [];
    for (const name of (await this.fs.readdir(seenDir)).slice().sort()) {
      const path = joinPath(seenDir, name);
      let mtimeMs;
      try {
        mtimeMs = (await this.fs.stat(path)).mtimeMs;
      } catch {
        continue;
      }
      if (mtimeMs === undefined) continue;
      if (now - Math.trunc(mtimeMs / 1000) > horizon) {
        await this.fs.unlink(path);
        expired.push(name);
      }
    }
    return expired;
  }

  /**
   * @param {string} path
   * @param {Uint8Array} data
   */
  async writeSynced(path, data) {
    await this.fs.writeFile(path, data);
    if (this.fs.sync) {
      await this.fs.sync(path);
    }
  }

  /**
   * Best-effort durability barrier on a queue directory.
   *
   * @param {string} name
   */
  async syncDir(name) {
    if (this.fs.sync) {
      await this.fs.sync(joinPath(this.root, name)).catch(() => {});
    }
  }
}

/**
 * @param {string} marker
 */
function validateSeenMarker(marker) {
  if (typeof marker !== "string" || !SEEN_RE.test(marker)) {
    throw new SpoolError(`malformed seen/ marker: ${JSON.stringify(marker)}`);
  }
}

/**
 * @param {import('./fs/node.js').FS} fs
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
