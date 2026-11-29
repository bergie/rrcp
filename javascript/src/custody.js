// Hop-by-hop custody acknowledgements — SPEC.md §4.2, §3.1.
//
// Canonical implementation: python/rrcp/custody.py. Two administrative
// records ride the protocol itself:
//
// * `cmd=rrcp-ccs` (grade `0`) — Compressed Custody Signals, emitted by
//   a receiver after processing an inbound custody job so the sender can
//   clear its `custody/` queue.
// * `cmd=rrcp-report` (grade `0`) — disposition reports for jobs that
//   carry the `report-deliv` (delivery) or `report-del` (deletion)
//   flags (§3.1).
//
// Both are infrastructure commands (`auth.INFRASTRUCTURE_COMMANDS`):
// they need no user capability, and they are never themselves
// acknowledged — a CCS answered with another CCS would recurse forever.

import { INFRASTRUCTURE_COMMANDS } from "./auth.js";
import { Envelope } from "./envelope.js";

/** One week, matching the §3.1 daemon default ttl for daemon-issued jobs. */
export const RECORD_TTL = 604800;

/**
 * Payload `cap` placeholder for administrative records. Infrastructure
 * commands skip Dacar verification by design (§5), so no real grant is
 * minted for them — but the header field itself is required (§3.1).
 */
export const INFRASTRUCTURE_CAP = "none";

const ID_RE = /^[0-9a-f]{8}$/;
const HASH32_RE = /^[0-9a-f]{32}$/;

/**
 * Serialize a Compressed Custody Signal record (§4.2 example).
 *
 * @param {string[]} accepted 8-hex job ids
 * @param {[string, string][]} rejected `[jobId, reason]` pairs; reason
 *        tokens are lowercase-hyphenated (they come from the dispatcher
 *        pipeline), so no quoting is needed
 * @returns {Uint8Array} empty lines are omitted
 */
export function ccsPayload(accepted, rejected) {
  /** @type {string[]} */
  const lines = [];
  if (accepted.length) lines.push(`accepted=${accepted.join(",")}`);
  if (rejected.length)
    lines.push(`rejected=${rejected.map(([id, reason]) => `${id}:${reason}`).join(",")}`);
  return new TextEncoder().encode(`${lines.join("\n")}${lines.length ? "\n" : ""}`);
}

/**
 * Parse a CCS payload into `(accepted, rejected)`. Malformed entries are
 * skipped rather than throwing: a CCS is an administrative record, and
 * dropping one id from reconciliation only delays its custody cleanup
 * until the next retry cycle.
 *
 * @param {Uint8Array} payload
 * @returns {{ accepted: string[], rejected: [string, string][] }}
 */
export function parseCcs(payload) {
  /** @type {string[]} */
  const accepted = [];
  /** @type {[string, string][]} */
  const rejected = [];
  for (const line of new TextDecoder().decode(payload).split("\n")) {
    const eq = line.indexOf("=");
    if (eq <= 0) continue;
    const key = line.slice(0, eq);
    const value = line.slice(eq + 1);
    if (key === "accepted") {
      for (const token of value.split(",")) {
        if (ID_RE.test(token)) accepted.push(token);
      }
    } else if (key === "rejected") {
      for (const token of value.split(",")) {
        const colon = token.indexOf(":");
        const id = colon === -1 ? token : token.slice(0, colon);
        const reason = colon === -1 ? "" : token.slice(colon + 1);
        if (ID_RE.test(id) && reason) rejected.push([id, reason]);
      }
    }
  }
  return { accepted, rejected };
}

/**
 * Serialize one disposition report line (§3.1 REPORT_DELIVERY/DELETION).
 *
 * @param {string} jobId
 * @param {string} statusToken
 * @returns {Uint8Array}
 */
export function reportPayload(jobId, statusToken) {
  return new TextEncoder().encode(`job=${jobId} status=${statusToken}\n`);
}

/**
 * Build one administrative record envelope (grade `0`, no flags).
 *
 * @param {string} cmd
 * @param {Uint8Array|string} identityHash this node's identity hash
 * @param {Uint8Array|string} dstHash the recipient's routable destination hash
 * @param {Uint8Array} payload
 * @param {number} created unix seconds
 * @param {number} ttl
 * @returns {Envelope}
 */
export function buildRecord(cmd, identityHash, dstHash, payload, created, ttl) {
  const hex = (/** @type {Uint8Array|string} */ hash) =>
    typeof hash === "string" ? hash : bytesToHex(hash);
  return new Envelope(
    {
      v: "1",
      id: randomId(),
      grade: "0",
      src: hex(identityHash),
      dst: hex(dstHash),
      created: String(created),
      ttl: String(ttl),
      cmd,
      cap: INFRASTRUCTURE_CAP,
    },
    payload,
  );
}

/**
 * Build a disposition report for `job` (an inbound Envelope).
 *
 * @param {any} job
 * @param {string} statusToken
 * @param {Uint8Array} identityHash
 * @param {{ ttl?: number, now?: number }} [options]
 * @returns {Envelope}
 */
export function buildReport(job, statusToken, identityHash, options = {}) {
  const now = options.now ?? Math.trunc(Date.now() / 1000);
  return buildRecord(
    "rrcp-report",
    identityHash,
    job.fields.src,
    reportPayload(job.id, statusToken),
    Math.trunc(now),
    options.ttl ?? RECORD_TTL,
  );
}

/**
 * Turn dispatch receipts into CCS and disposition-report jobs. Called by
 * convergence layers after dispatching `rx/` jobs. Custody receipts are
 * grouped per sender destination into one CCS (§4.2 lists several ids in
 * a single record); disposition reports are per job. Returns the
 * enqueued envelopes. Infrastructure records never receive
 * acknowledgements of their own.
 *
 * @param {import('./spool.js').Spool} spool
 * @param {import('./dispatcher.js').Receipt[]} receipts
 * @param {Uint8Array} identityHash this node's identity hash
 * @param {{ ttl?: number, now?: number }} [options]
 * @returns {Promise<Envelope[]>}
 */
export async function emitAcknowledgements(spool, receipts, identityHash, options = {}) {
  const ttl = options.ttl ?? RECORD_TTL;
  const now =
    options.now === undefined || options.now === null
      ? Math.trunc(Date.now() / 1000)
      : Math.trunc(options.now);
  /** @type {Map<string, { accepted: string[], rejected: [string, string][] }>} */
  const groups = new Map();
  /** @type {Envelope[]} */
  const envelopes = [];
  for (const receipt of receipts) {
    if (INFRASTRUCTURE_COMMANDS.has(receipt.cmd)) continue;
    if (!HASH32_RE.test(receipt.src)) {
      // malformed ingest junk (§4.3): no sender to acknowledge
      continue;
    }
    /** @type {Uint8Array|string} */
    let dst = receipt.senderDestinationHash;
    if (!dst) {
      // self-attested physical-media bearer (§4.3): address the sender's
      // identity hash, like every other reply job
      dst = receipt.src;
    }
    const dstHex = typeof dst === "string" ? dst : bytesToHex(dst);
    if (receipt.custody) {
      const group = groups.get(dstHex) ?? { accepted: [], rejected: [] };
      groups.set(dstHex, group);
      if (receipt.status === "delivered") {
        group.accepted.push(receipt.id);
      } else {
        group.rejected.push([receipt.id, receipt.reason ?? receipt.status]);
      }
    }
    if (receipt.reportDelivery && receipt.status === "delivered") {
      envelopes.push(
        buildRecord(
          "rrcp-report",
          identityHash,
          dstHex,
          reportPayload(receipt.id, "delivered"),
          now,
          ttl,
        ),
      );
    }
    if (receipt.reportDeletion && receipt.status === "expired") {
      envelopes.push(
        buildRecord(
          "rrcp-report",
          identityHash,
          dstHex,
          reportPayload(receipt.id, "expired"),
          now,
          ttl,
        ),
      );
    }
  }
  for (const dstHex of [...groups.keys()].sort()) {
    const { accepted, rejected } = groups.get(dstHex);
    envelopes.push(
      buildRecord("rrcp-ccs", identityHash, dstHex, ccsPayload(accepted, rejected), now, ttl),
    );
  }
  for (const envelope of envelopes) {
    await spool.enqueue(envelope);
  }
  return envelopes;
}

/** @returns {string} */
function randomId() {
  return globalThis.crypto.randomUUID().replace(/-/g, "").slice(0, 8);
}

/**
 * @param {Uint8Array} bytes
 * @returns {string}
 */
function bytesToHex(bytes) {
  let hex = "";
  for (const byte of bytes) hex += byte.toString(16).padStart(2, "0");
  return hex;
}
