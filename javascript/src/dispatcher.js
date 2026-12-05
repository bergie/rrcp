// Execution dispatcher — SPEC.md §5.
//
// Canonical implementation: python/rrcp/dispatcher.py. When a job lands
// in `rx/` the pipeline runs: dedup against `seen/`, expiration, Dacar
// authorization of the `cap` token, allowlisted handler execution,
// commit, and `xferlog` accounting. Only explicitly registered handlers
// run, and share-scoped commands are rejected without a valid
// capability for the authenticated sender.

import { AuthorizationError, authorizationTarget } from "./auth.js";
import {
  EnvelopeError,
  MAX_ENVELOPE_BYTES,
  parse as parseEnvelope,
} from "./envelope.js";
import { joinPath } from "./paths.js";
import { sha256Hex } from "./sha256.js";

/** Envelope `args` are malformed. */
export class ArgumentError extends Error {}

/** No allowlisted handler exists for the command. */
export class UnknownCommandError extends Error {}

/**
 * A handler rejects the job; `reason` becomes the xferlog disposition.
 * Handlers use this for terminal rejections the dispatcher itself cannot
 * judge (e.g. the §9 `lxm` handler's `unseal-failed` and `title-denied`).
 */
export class CommandRejected extends Error {
  /** @param {string} reason */
  constructor(reason) {
    super(reason);
    this.reason = reason;
  }
}

/**
 * Bearers whose carrier itself vouches for delivery integrity, so a
 * job's self-declared `src` field is acceptable as the authorization
 * identity: physical-media sneakernet and LXMF paper ingest (§4.3).
 * Over any link-based bearer the sender must instead be attested by the
 * convergence layer (link identity, §4.1) — caps are bearer tokens, so
 * an unattested `src` claim must never authorize a job.
 */
export const SELF_ATTESTED_BEARERS = new Set(["sneakernet", "paper"]);

/**
 * @param {string} value
 * @returns {Record<string, string>}
 */
export function parseArgs(value) {
  /** @type {Record<string, string>} */
  const args = {};
  for (const token of (value || "").split(" ")) {
    if (!token) continue;
    const eq = token.indexOf("=");
    const key = token.slice(0, eq);
    if (eq <= 0 || !key || key in args) {
      throw new ArgumentError(`malformed args token: ${JSON.stringify(token)}`);
    }
    args[key] = token.slice(eq + 1);
  }
  return args;
}

/**
 * Outcome of processing one `rx/` job. Convergence layers turn receipts
 * into Compressed Custody Signals and disposition reports (§4.2, §3.1).
 */
export class Receipt {
  /**
   * @param {Record<string, any>} envelope
   * @param {string} status delivered|duplicate|expired|rejected
   * @param {{ reason?: string, size?: number, durationMs?: number }} [detail]
   */
  constructor(
    envelope,
    status,
    { reason, size = 0, durationMs = 0, senderDestinationHash = null } = {},
  ) {
    this.id = envelope.id;
    this.src = envelope.fields.src;
    this.cmd = envelope.cmd;
    this.grade = envelope.grade;
    this.status = status;
    this.reason = reason;
    this.size = size;
    this.durationMs = durationMs;
    this.custody = envelope.hasFlag("custody");
    this.reportDelivery = envelope.hasFlag("report-deliv");
    this.reportDeletion = envelope.hasFlag("report-del");
    // the sender's routable transport destination hash, provided by
    // link-based convergence layers so CCS/report records reach the
    // peer instead of an unroutable identity hash
    this.senderDestinationHash = senderDestinationHash;
    // for §9 cmd=lxm jobs the handler surfaces the unsealed paper
    // contents here: {title, source, content} — hosts whose policy
    // store lives above the dispatcher apply the same verified
    // operations themselves (§5 receipt, §9.1)
    this.paper = arguments[2]?.paper ?? {};
  }

  toString() {
    const detail = this.reason ? ` (${this.reason})` : "";
    return `<Receipt ${this.id} ${this.status}${detail}>`;
  }
}

/** Placeholder for an rx/ file that does not parse (§4.3 ingest junk). */
class MalformedEnvelope {
  /** @param {string} name */
  constructor(name) {
    this.id = name.endsWith(".rrcp") ? name.slice(0, -".rrcp".length) : name;
    this.fields = { src: "-" };
    this.cmd = "-";
    this.grade = "-";
  }

  /** @returns {boolean} */
  hasFlag() {
    return false;
  }

  /** @returns {string} */
  sha256() {
    return "";
  }
}

/** Consumes `rx/` jobs through the §5 pipeline. */
export class Dispatcher {
  /**
   * @param {import('./spool.js').Spool} spool
   * @param {import('./auth.js').SharePolicy} policy mandatory — there is
   *        no unauthenticated dispatch path
   * @param {Record<string, (envelope: any, args: Record<string, string>) => Promise<void>|void>} handlers
   *        the allowlist
   * @param {number|(() => number)} [now]
   */
  constructor(spool, policy, handlers, now) {
    this.spool = spool;
    this.policy = policy;
    this.handlers = { ...handlers };
    this._now = now;
  }

  /** @returns {number} */
  _time() {
    if (this._now === null || this._now === undefined)
      return Math.trunc(Date.now() / 1000);
    if (typeof this._now === "function") return Math.trunc(this._now());
    return Math.trunc(this._now);
  }

  /**
   * Process every job currently in `rx/`; returns receipts. Unlike `tx/`,
   * `rx/` may contain files that do not parse (sneakernet ingest, §4.3);
   * those are removed and reported as `rejected:malformed-envelope`.
   * `senderHash` is the link-attested RNS Identity hash of the sender
   * (§4.1 CLAs). Over link-based bearers it is mandatory: without it
   * authorization fails with `unauthenticated-sender` rather than falling
   * back to the attacker-chosen `src` field. Only self-attested
   * physical-media bearers (sneakernet, paper) fall back to `src`.
   *
   * @param {{ bearer?: string, now?: number, senderHash?: Uint8Array|null, senderDestinationHash?: Uint8Array|null }} [options]
   * @returns {Promise<Receipt[]>}
   */
  async processRx({
    bearer = "-",
    now,
    senderHash = null,
    senderDestinationHash = null,
  } = {}) {
    const receipts = [];
    const directory = joinPath(this.spool.root, "rx");
    const names = (await this.spool.fs.readdir(directory)).slice().sort();
    for (const name of names) {
      if (!name.endsWith(".rrcp")) continue;
      receipts.push(
        await this._processPath(
          joinPath(directory, name),
          bearer,
          now,
          senderHash,
          senderDestinationHash,
        ),
      );
    }
    return receipts;
  }

  /**
   * @param {string} path
   * @param {string} bearer
   * @param {number|undefined} now
   * @param {Uint8Array|null} senderHash
   * @returns {Promise<Receipt>}
   */
  async _processPath(path, bearer, now, senderHash, senderDestinationHash) {
    const started = Date.now();
    const resolvedNow = now === undefined ? this._time() : Math.trunc(now);
    const size = (await this.spool.fs.stat(path)).size;
    /** @type {any} */
    let envelope;
    if (size > MAX_ENVELOPE_BYTES) {
      // files can land in rx/ past the ingest bound only via a lenient
      // sneakernet drop (§4.3); consume them without reading
      await this.spool.fs.unlink(path);
      const durationMs = Date.now() - started;
      envelope = new MalformedEnvelope(path.split("/").pop() || path);
      await this._log(
        resolvedNow,
        envelope,
        size,
        durationMs,
        bearer,
        "rejected",
        "oversized-envelope",
      );
      return new Receipt(envelope, "rejected", {
        reason: "oversized-envelope",
        size,
        durationMs,
      });
    }
    try {
      envelope = parseEnvelope(await this.spool.fs.readFile(path));
    } catch (error) {
      if (!(error instanceof EnvelopeError)) throw error;
      await this.spool.fs.unlink(path);
      const durationMs = Date.now() - started;
      envelope = new MalformedEnvelope(path.split("/").pop() || path);
      await this._log(
        resolvedNow,
        envelope,
        size,
        durationMs,
        bearer,
        "rejected",
        "malformed-envelope",
      );
      return new Receipt(envelope, "rejected", {
        reason: "malformed-envelope",
        size,
        durationMs,
      });
    }
    const context = { senderHash, senderDestinationHash, paper: null };
    const { status, reason } = await this._run(
      envelope,
      path,
      resolvedNow,
      bearer,
      senderHash,
      senderDestinationHash,
      context,
    );
    const durationMs = Date.now() - started;
    // every terminal state consumes the job from rx/
    await this.spool.fs.unlink(path);
    await this._log(
      resolvedNow,
      envelope,
      size,
      durationMs,
      bearer,
      status,
      reason,
    );
    return new Receipt(envelope, status, {
      reason,
      size,
      durationMs,
      senderDestinationHash,
      paper: context.paper ?? undefined,
    });
  }

  /**
   * The pipeline proper.
   *
   * @param {any} envelope
   * @param {string} path
   * @param {number} now
   * @param {string} bearer
   * @param {Uint8Array|null} senderHash
   * @returns {Promise<{ status: string, reason?: string }>}
   */
  async _run(envelope, _path, now, bearer, senderHash, senderDestinationHash, context) {
    // Replay marker: digest over the FULL serialized envelope, not just
    // the payload. A retransmitted job has byte-identical serialization
    // and is deduplicated; a new job that merely carries an identical
    // payload (e.g. a periodic sync-manifest, whose re-evaluation is the
    // point) is processed again — handlers are idempotent. Payload-only
    // markers were observed live to permanently swallow periodic
    // manifests, so one-sided peer edits were never discovered.
    const marker = sha256Hex(envelope.serialize());

    // 1. Deduplication (§5): replayed jobs get a duplicate ACK if the
    // sender asked for custody, and are dropped.
    if (await this.spool.hasSeen(marker)) {
      return { status: "duplicate" };
    }

    // 2. Expiration check (§5): past created + ttl the job dies.
    if (envelope.expired(now)) {
      return { status: "expired" };
    }

    const cmd = envelope.cmd;
    const handler = this.handlers[cmd];
    if (handler === undefined) {
      return { status: "rejected", reason: "unknown-cmd" };
    }

    /** @type {Record<string, string>} */
    let args;
    try {
      args = parseArgs(envelope.fields.args || "");
    } catch (error) {
      if (!(error instanceof ArgumentError)) throw error;
      return { status: "rejected", reason: "malformed-args" };
    }

    // 3. Dacar authorization (§5): every user command requires a valid
    // cap token — sync verbs for the exact relation they need on the
    // share, other commands an execute grant on rrcp:cmd:<cmd> —
    // granted to the authenticated sender (link identity when the CLA
    // provides one; the envelope src only on self-attested
    // physical-media bearers).
    /** @type {[string, string]|null} */
    let target;
    try {
      target = authorizationTarget(cmd, args);
    } catch {
      return { status: "rejected", reason: "malformed-args" };
    }
    if (target !== null) {
      const [objectId, relation] = target;
      let grantee = senderHash;
      if (grantee === null || grantee === undefined) {
        if (!SELF_ATTESTED_BEARERS.has(bearer)) {
          return { status: "rejected", reason: "unauthenticated-sender" };
        }
        try {
          grantee = hexToBytes(envelope.fields.src);
        } catch {
          return { status: "rejected", reason: "malformed-args" };
        }
      }
      try {
        await this.policy.authorizeObject(
          objectId,
          relation,
          envelope.fields.cap || "",
          grantee,
        );
      } catch (error) {
        if (!(error instanceof AuthorizationError)) throw error;
        return { status: "rejected", reason: "cap-denied" };
      }
    }

    // 4. Allowlisted handler execution; handler failures are contained.
    // Handlers receive the connection context (link-attested sender
    // identity hash and the sender's transport destination hash) so
    // reply jobs are addressed to a routable destination; handlers may
    // deposit per-job receipt fields (the §9 unsealed paper) into it.
    try {
      await handler(envelope, args, context);
    } catch (error) {
      if (error instanceof CommandRejected) {
        return { status: "rejected", reason: error.reason };
      }
      // contained, but never silent: an unlogged handler failure is
      // undiagnosable on a headless node; stderr may be absent in a
      // browser, so the sink is optional
      globalThis.process?.stderr?.write(
        `rrcpd: handler ${cmd} failed on job ${envelope.id}: ${error?.stack ?? error}\n`,
      );
      return { status: "rejected", reason: "handler-error" };
    }

    // 5. Commit: mark seen so replays are caught.
    await this.spool.markSeen(marker);
    return { status: "delivered" };
  }

  /**
   * Append one audit line to `state/xferlog` (§5 accounting).
   *
   * @param {number} now
   * @param {any} envelope
   * @param {number} size
   * @param {number} durationMs
   * @param {string} bearer
   * @param {string} status
   * @param {string|undefined} reason
   */
  async _log(now, envelope, size, durationMs, bearer, status, reason) {
    const statusToken = reason ? `${status}:${reason}` : status;
    const line =
      `${now} ${envelope.fields.src} ${size} ${durationMs} ${bearer} ` +
      `${envelope.grade} ${envelope.cmd} ${statusToken}\n`;
    await this.spool.fs.appendFile(
      joinPath(this.spool.root, "state", "xferlog"),
      new TextEncoder().encode(line),
    );
  }
}

/**
 * @param {string} hex
 * @returns {Uint8Array}
 */
function hexToBytes(hex) {
  if (!/^[0-9a-f]*$/.test(hex) || hex.length % 2 !== 0) {
    throw new RangeError("malformed hex");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}
