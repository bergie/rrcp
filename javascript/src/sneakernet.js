// Sneakernet convergence layer — SPEC.md §4.3.
//
// Canonical implementation: python/rrcp/sneakernet.py. Removable media
// (USB stick, microSD) as a bearer: a courier carries envelopes between
// nodes that share no network at all. The media is dumb — plain files,
// no daemon, no Reticulum — and every RRCP implementation must be able
// to ingest a stick written by any other, so the layout is part of the
// interchange format:
//
//     <mount>/rrcp/
//     ├── in/          # envelopes addressed to nodes down-route
//     ├── tmp/         # staging for atomic rename() onto in/
//     └── delivered/   # zero-byte ingest ledger (envelope sha256 markers)
//
// A mount operation runs in two phases. **Unload** consumes every in/
// envelope addressed to one of this node's destination hashes into rx/
// (verifying sha256 and the §8 ingest bound), marks `delivered/` so the
// stick never re-offers it, and deletes expired envelopes and junk;
// envelopes addressed elsewhere stay for later hops on a multi-drop
// route. The §5 dispatcher then runs with `bearer=sneakernet` — a
// self-attested physical-media bearer, so the Dacar `cap` token is the
// entire security model. **Load** drains eligible tx/ jobs onto in/:
// grade within the bearer policy, not expired before courier ETA, not
// already in the receiver's `delivered/` ledger, within the media
// budget. Custody-flagged jobs move to `custody/` until the CCS
// returns on a later trip; unflagged jobs are consumed like on any
// other bearer.
//
// All media access goes through the spool's injectable FS adapter, so
// the exchange also runs in browsers (e.g. against an OPFS-backed
// "download folder" adapter).

import { EnvelopeError, MAX_ENVELOPE_BYTES, parse } from "./envelope.js";
import { isEligible } from "./grades.js";
import { joinPath } from "./paths.js";
import { sha256Hex } from "./sha256.js";
import { SEEN_HORIZON_SECONDS } from "./spool.js";

/** Envelopes on the media awaiting ingest by their addressed node. */
export function inDir(mount) {
  return joinPath(mount, "rrcp", "in");
}

/** Crash-safe staging for loads onto the media (rename() target). */
export function stagingDir(mount) {
  return joinPath(mount, "rrcp", "tmp");
}

/** Ingest ledger: `delivered/<sha256-of-carried-bytes>` markers. */
export function ledgerDir(mount) {
  return joinPath(mount, "rrcp", "delivered");
}

const LEDGER_RE = /^[0-9a-f]{64}$/;

function assertLedgerMarker(digest) {
  if (!LEDGER_RE.test(digest)) {
    throw new Error(`malformed ledger marker: ${JSON.stringify(digest)}`);
  }
}

/** Outcome of one unload phase (media → spool → §5 pipeline). */
export class UnloadResult {
  constructor() {
    /** @type {string[]} job ids ingested into this node's spool */
    this.ingested = [];
    /** @type {string[]} job ids addressed to other nodes, left for later hops */
    this.carried = [];
    /** unparseable/oversized files consumed un-read */
    this.junk = 0;
    /** expired envelopes deleted from the media (§3.1) */
    this.expired = 0;
    /** receipts from the dispatcher run (bearer=sneakernet) */
    this.receipts = [];
  }
}

/** Outcome of one load phase (tx/ → media). */
export class LoadResult {
  constructor() {
    /** @type {string[]} job ids copied onto the media */
    this.loaded = [];
    /** @type {string[]} job ids moved to `custody/` awaiting the return CCS */
    this.custody = [];
    this.skippedLedger = 0;
    this.skippedGrade = 0;
    this.skippedEta = 0;
    this.skippedBudget = 0;
    /** expired envelopes deleted from the media (§3.1) */
    this.expired = 0;
  }
}

/**
 * The sneakernet CLA over one removable-media mount point.
 *
 * `spool` and `dispatcher` are the local node (dispatcher optional for
 * pure relay usage). `selfHashes` lists this node's addressable
 * destination hashes as Uint8Array or hex (identity hash plus the
 * `rrcp.transport` destination in daemon wiring). `maxGrade` and
 * `maxBytes` are the §4.1 link-policy tuple for this bearer; a stick is
 * the ultimate bulk bearer, so the defaults accept everything.
 */
export class Exchange {
  /**
   * @param {import('./spool.js').Spool} spool
   * @param {import('./dispatcher.js').Dispatcher|null} dispatcher
   * @param {{ selfHashes?: Array<Uint8Array|string>, maxGrade?: string, maxBytes?: number|null, now?: number|(() => number) }} [options]
   */
  constructor(spool, dispatcher = null, { selfHashes = [], maxGrade = "z", maxBytes = null, now } = {}) {
    this.spool = spool;
    this.fs = spool.fs;
    this.dispatcher = dispatcher;
    this.selfHashes = new Set(
      (selfHashes || []).map((hash) =>
        typeof hash === "string"
          ? hash.toLowerCase()
          : Array.from(hash, (b) => b.toString(16).padStart(2, "0")).join(""),
      ),
    );
    this.maxGrade = maxGrade;
    this.maxBytes = maxBytes;
    this._now = now;
  }

  /** @returns {number} */
  _time() {
    if (this._now === null || this._now === undefined)
      return Math.trunc(Date.now() / 1000);
    if (typeof this._now === "function") return Math.trunc(this._now());
    return Math.trunc(this._now);
  }

  async _ensureMedia(mount) {
    for (const dir of [inDir(mount), stagingDir(mount), ledgerDir(mount)]) {
      await this.fs.mkdir(dir, { recursive: true });
    }
  }

  async _ledgerHas(mount, digest) {
    assertLedgerMarker(digest);
    try {
      await this.fs.stat(joinPath(ledgerDir(mount), digest));
      return true;
    } catch {
      return false;
    }
  }

  async _ledgerMark(mount, digest) {
    assertLedgerMarker(digest);
    const path = joinPath(ledgerDir(mount), digest);
    try {
      await this.fs.stat(path);
      return;
    } catch {
      await this.fs.writeFile(path, new Uint8Array(0));
    }
  }

  /** GC ledger markers older than `horizon`, mirroring `seen/` GC. */
  async _ledgerPrune(mount, now, horizon = SEEN_HORIZON_SECONDS) {
    const removed = [];
    const directory = ledgerDir(mount);
    for (const name of (await this.fs.readdir(directory)).slice().sort()) {
      const path = joinPath(directory, name);
      let mtimeMs;
      try {
        mtimeMs = (await this.fs.stat(path)).mtimeMs;
      } catch {
        continue;
      }
      if (mtimeMs === undefined) continue;
      if (now - Math.trunc(mtimeMs / 1000) > horizon) {
        await this.fs.unlink(path);
        removed.push(name);
      }
    }
    return removed;
  }

  /**
   * One courier visit: unload return traffic, then load outbound.
   *
   * @param {string} mount
   * @param {{ etaSeconds?: number }} [options]
   * @returns {Promise<{ unloaded: UnloadResult, loaded: LoadResult }>}
   */
  async sync(mount, { etaSeconds = 0 } = {}) {
    const unloaded = await this.unload(mount);
    const loaded = await this.load(mount, { etaSeconds });
    return { unloaded, loaded };
  }

  /**
   * Ingest the media's envelopes addressed to this node (§4.3).
   *
   * @param {string} mount
   * @returns {Promise<UnloadResult>}
   */
  async unload(mount) {
    await this._ensureMedia(mount);
    const now = this._time();
    const directory = inDir(mount);
    const result = new UnloadResult();
    for (const name of (await this.fs.readdir(directory)).slice().sort()) {
      if (!name.endsWith(".rrcp")) continue;
      const path = joinPath(directory, name);
      let data;
      try {
        data = await this.fs.readFile(path);
      } catch {
        continue;
      }
      if (data.length > MAX_ENVELOPE_BYTES) {
        // oversized junk can only arrive by physical media; the
        // dispatcher consumes the same way once in rx/ (§4.3)
        await this.fs.unlink(path);
        result.junk += 1;
        continue;
      }
      let envelope;
      try {
        envelope = parse(data);
      } catch (error) {
        if (!(error instanceof EnvelopeError)) throw error;
        await this.fs.unlink(path);
        result.junk += 1;
        continue;
      }
      if (envelope.expired(now)) {
        // §3.1: any node holding a job past created + ttl MUST delete
        // it — the mounted media counts as held
        await this.fs.unlink(path);
        result.expired += 1;
        continue;
      }
      if (!this.selfHashes.has(envelope.fields.dst.toLowerCase())) {
        // addressed to a later hop on a multi-drop route
        result.carried.push(envelope.id);
        continue;
      }
      try {
        await this.spool.receive(data);
      } catch (error) {
        if (!(error instanceof EnvelopeError)) throw error;
        // payload digest failure: a corrupted copy is worthless,
        // consume it so the stick does not carry it forever
        await this.fs.unlink(path);
        result.junk += 1;
        continue;
      }
      await this._ledgerMark(mount, sha256Hex(data));
      await this.fs.unlink(path);
      result.ingested.push(envelope.id);
    }
    if (this.dispatcher !== null) {
      result.receipts = await this.dispatcher.processRx({ bearer: "sneakernet" });
    }
    return result;
  }

  /**
   * Drain eligible `tx/` jobs onto the media (§4.1 policy tuple).
   * `etaSeconds` is the expected courier travel time: a job that
   * expires before it could reach its recipient is not loaded, so a
   * slow trip never delivers dead letters.
   *
   * @param {string} mount
   * @param {{ etaSeconds?: number }} [options]
   * @returns {Promise<LoadResult>}
   */
  async load(mount, { etaSeconds = 0 } = {}) {
    await this._ensureMedia(mount);
    const now = this._time();
    const result = new LoadResult();
    const expiredFromTx = await this.spool.purgeExpired(now);
    result.expired += expiredFromTx.length;
    await this._ledgerPrune(mount, now);
    result.expired += await this._gcMedia(mount, now);
    const directory = inDir(mount);
    let budget = this.maxBytes;
    for (const { envelope, path } of await this.spool.jobs("tx")) {
      if (this.selfHashes.has(envelope.fields.dst.toLowerCase())) continue;
      if (!isEligible(envelope.grade, this.maxGrade)) {
        result.skippedGrade += 1;
        continue;
      }
      if (envelope.expired(now + etaSeconds)) {
        result.skippedEta += 1;
        continue;
      }
      let data;
      try {
        data = await this.fs.readFile(path);
      } catch {
        continue;
      }
      const digest = sha256Hex(data);
      if (await this._ledgerHas(mount, digest)) {
        // the recipient already took this job on an earlier trip
        result.skippedLedger += 1;
        continue;
      }
      if (budget !== null && data.length > budget) {
        result.skippedBudget += 1;
        continue;
      }
      const staging = joinPath(stagingDir(mount), envelope.filename);
      await this.fs.writeFile(staging, data);
      if (this.fs.sync) await this.fs.sync(staging);
      await this.fs.rename(staging, joinPath(directory, envelope.filename));
      if (budget !== null) budget -= data.length;
      if (envelope.hasFlag("custody")) {
        // keep the local copy until the CCS walks back (§4.2)
        await this.spool.toCustody(envelope);
        result.custody.push(envelope.id);
      } else {
        await this.fs.unlink(path);
      }
      result.loaded.push(envelope.id);
    }
    return result;
  }

  /** Delete expired envelopes riding the media; returns the count. */
  async _gcMedia(mount, now) {
    const directory = inDir(mount);
    let expired = 0;
    for (const name of (await this.fs.readdir(directory)).slice().sort()) {
      if (!name.endsWith(".rrcp")) continue;
      const path = joinPath(directory, name);
      let envelope;
      try {
        envelope = parse(await this.fs.readFile(path));
      } catch (error) {
        if (error instanceof EnvelopeError) continue;
        throw error;
      }
      if (envelope.expired(now)) {
        await this.fs.unlink(path);
        expired += 1;
      }
    }
    return expired;
  }
}
