// RNS convergence layer adapter — SPEC.md §4.1.
//
// Canonical implementation: python/rrcp/transport.py, ported onto
// reticulum-js (@reticulum/core Link/Request/Resource + @reticulum/node
// TCP interfaces). Small control jobs (<= 380 bytes) round-trip through
// `/rrcp/exec` request handlers; bulk envelopes travel as Resources;
// tx/ drains opportunistically in spool order filtered by the link's
// max_grade/max_bytes policy. Outbound links attest their identity so
// the receiving dispatcher authorizes Dacar caps against the
// link-attested RNS Identity hash.
//
// Byte-offset resume (§4.1 reactive fragmentation) is deferred: reticulum-js
// Resources retransmit failed parts internally, mirroring the Python side.

import { Destination, DestType, Link, Resource } from "@reticulum/core";
import { TransportCore } from "@reticulum/core/src/transport/transport.js";
import { buildReport, emitAcknowledgements } from "./custody.js";
import { EnvelopeError } from "./envelope.js";
import { isEligible } from "./grades.js";
import { sha256Hex } from "./sha256.js";

const DECODER = new TextDecoder();
const ENCODER = new TextEncoder();

/** Path registered for small control jobs (§4.1). */
export const EXEC_PATH = "/rrcp/exec";

/** Jobs up to this size go over link.request() (§4.1). */
export const SMALL_JOB_BYTES = 380;

/**
 * The per-drain-pass budget on grade-A jobs: once this many priority
 * sends succeed in one pass, the rest wait for the next pass so grade-G
 * bulk (deltas, content-sync batches) always gets drain time. Flash (0)
 * is exempt — safety traffic is never budgeted.
 */
export const A_GRADE_BUDGET = 32;

/**
 * Minimum spacing between path requests for one peer (ms). Path requests
 * are proof-of-work stamped on RNS >= 1.6.2, so a leaf client behind a
 * transport hop re-asks at most once per window instead of on every dial
 * cycle.
 */
export const PATH_REQUEST_WINDOW_MS = 60000;

/**
 * Default retransmit timeout for custody jobs awaiting CCS acceptance
 * (§4.2, configurable via the `custodyRetry` option).
 */
export const CUSTODY_RETRY_SECONDS = 300;

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * One RNS destination driving a spool (§4.1 primary CLA). Destination
 * creation is asynchronous — construct via {@link Transport.create}.
 */
export class Transport {
  /** Coalesces concurrent drain runs (the callback + daemon-loop paths). */
  #draining = false;
  /**
   * @param {Object} options
   * @param {import('@reticulum/core').Identity} options.identity
   * @param {import('./spool.js').Spool} options.spool
   * @param {import('./dispatcher.js').Dispatcher|null} [options.dispatcher]
   * @param {import('@reticulum/core').Reticulum} options.rns a booted Reticulum
   * @param {string} [options.maxGrade] lowest-priority grade the link accepts
   * @param {number|null} [options.maxBytes]
   * @param {string} [options.appName]
   * @param {string} [options.aspect]
   * @param {number|(() => number)} [options.now]
   * @param {number} [options.custodyRetry] retransmit timeout for custody
   *        jobs awaiting CCS acceptance (§4.2)
   * @returns {Promise<Transport>}
   */
  static async create({
    identity,
    spool,
    dispatcher = null,
    maxGrade = "z",
    maxBytes = null,
    appName = "rrcp",
    aspect = "transport",
    now,
    rns,
    stamps = true,
    custodyRetry = CUSTODY_RETRY_SECONDS,
  }) {
    const transport = new Transport(
      identity,
      spool,
      dispatcher,
      maxGrade,
      maxBytes,
      now,
    );
    transport.custodyRetry = custodyRetry;
    transport._name = [appName, aspect].join(".");
    transport.rns = rns;
    // RNS 1.6 announce stamps are proof-of-work mined at announce time.
    // Production operation stamps and enforces; tests and CI opt out for
    // speed (stamps=false), which is fleet-consistent: a node that does
    // not stamp must also accept unstamped peers. Opting out clears the
    // full RNS 1.6.2 flag set — generation (destinations, path and link
    // requests), enforcement, and the announce timebase throttle — since
    // leaving enforcement on would drop the very traffic we no longer stamp.
    if (stamps) {
      // production: keep the reticulum-js 0.11 (RNS 1.6.2 parity) defaults
    } else {
      if ("STAMPS_ENABLED" in TransportCore) TransportCore.STAMPS_ENABLED = false;
      if ("STAMP_DESTINATIONS" in TransportCore) TransportCore.STAMP_DESTINATIONS = false;
      if ("STAMP_PATH_REQUESTS" in TransportCore) TransportCore.STAMP_PATH_REQUESTS = false;
      if ("STAMP_LINK_REQUESTS" in TransportCore) TransportCore.STAMP_LINK_REQUESTS = false;
      if ("ALWAYS_STAMP_LINK_REQUESTS" in TransportCore) TransportCore.ALWAYS_STAMP_LINK_REQUESTS = false;
      if ("STAMPS_ENFORCED" in TransportCore) TransportCore.STAMPS_ENFORCED = false;
      if ("LR_STAMPS_ENFORCED" in TransportCore) TransportCore.LR_STAMPS_ENFORCED = false;
      if ("THROTTLE_TIMEBASE_ANNOUNCES" in TransportCore) TransportCore.THROTTLE_TIMEBASE_ANNOUNCES = false;
    }
    transport.destination = await Destination.IN(
      transport._name,
      DestType.SINGLE,
      identity,
      rns,
    );
    rns.transport.bindLocalDestination(transport.destination);
    rns.registerDestination(transport.destination);
    transport.destination.addEventListener(
      "link_request",
      async (/** @type {any} */ event) => {
        try {
          const link = await transport.destination.acceptLink(
            event.detail.packet,
          );
          transport._setupLink(link);
        } catch {
          // a failed handshake tears itself down; never fatal to the server
        }
      },
    );
    await transport.destination.registerRequestHandler(EXEC_PATH, {
      responseGenerator: (_path, data, _requestId, _remoteIdentity, _requestTime, link) =>
        transport._execRequest(data, link),
    });
    await transport.announce();
    return transport;
  }

  /** @private */
  constructor(identity, spool, dispatcher, maxGrade, maxBytes, now) {
    this.identity = identity;
    this.spool = spool;
    this.dispatcher = dispatcher;
    this.maxGrade = maxGrade;
    this.maxBytes = maxBytes;
    this._now = now;
    this.links = [];
    this.dialAttempts = new Map(); // peer dial key (hex) -> monotonic ms
    this.pathRequests = new Map(); // peer dial key (hex) -> monotonic ms
    this.events = []; // [kind, detail] tuples for tests and status
  }

  /** @returns {Uint8Array} The 16-byte destination hash. */
  get destinationHash() {
    return this.destination.destinationHash;
  }

  /** (Re)announce so peers can resolve a path. @returns {Promise<void>} */
  async announce() {
    await this.destination.announce();
  }

  /** @returns {number} */
  _time() {
    if (this._now === null || this._now === undefined)
      return Math.trunc(Date.now() / 1000);
    if (typeof this._now === "function") return Math.trunc(this._now());
    return Math.trunc(this._now);
  }

  /**
   * Open a link to a peer announced destination (§4.1). The peer's
   * identity is recalled from the local announce table — by the
   * destination hash (the `--peer` value, default) when known, falling
   * back to an identity-hash recall — and the outbound destination
   * rebuilt with the same app name/aspect.
   *
   * @param {Uint8Array} peerIdentityHash the peer's 16-byte identity hash
   *        or transport destination hash
   * @param {{ timeoutMs?: number }} [options]
   * @returns {Promise<any>} the active link
   */
  async connect(peerIdentityHash, { timeoutMs = 30000 } = {}) {
    const remoteIdentity =
      (await this.rns.transport.recallIdentity(peerIdentityHash)) ??
      (await this.rns.transport.recallIdentity(peerIdentityHash, true));
    if (!remoteIdentity) {
      // Behind a transport hop (boundary-mode uplinks) peer announces do
      // not propagate to leaf clients — but path requests do, and the
      // path response carries the announce data. Ask the network instead
      // of waiting for an announce that never comes; the next cycle's
      // recall then succeeds. A path request is proof-of-work stamped on
      // RNS >= 1.6.2, so it is throttled to one per peer per window —
      // re-asking every dial cycle would burn CPU for a peer that
      // cannot answer yet.
      const pending = this.recentlyRequestedPath(peerIdentityHash)
        ? "path request pending"
        : "path requested";
      if (pending === "path requested") {
        this.pathRequests.set(dialKey(peerIdentityHash), performance.now());
        await this.rns.transport.requestPath?.(peerIdentityHash).catch(() => {});
      }
      throw new Error(
        `no announced identity known for ${bytesToHex(peerIdentityHash)} (${pending})`,
      );
    }
    // recorded only after the recall succeeds: a recall failure (the
    // peer has not announced yet) is transient and retries on the next
    // cycle, while a dial past this point has a pending path/link
    // request that RNS times out on its own — no re-dial spam (see
    // recentlyDialled)
    this.dialAttempts.set(dialKey(peerIdentityHash), performance.now());
    const destination = await Destination.OUT(
      this._name,
      DestType.SINGLE,
      remoteIdentity,
      this.rns,
    );
    const hash = destination.destinationHash;
    if (!this.rns.transport.hasPath?.(hash)) {
      await this.rns.transport.requestPath?.(hash).catch(() => {});
      const deadline = Date.now() + timeoutMs;
      while (Date.now() < deadline && !this.rns.transport.hasPath?.(hash)) {
        await sleep(200);
      }
    }
    const link = await Link.initiate(
      destination,
      destination.interfaceLayer.transport,
    );
    await link.whenActive(timeoutMs);
    await link.identify(this.identity);
    this._setupLink(link);
    return link;
  }

  /**
   * @private @param {any} link
   */
  _setupLink(link) {
    this.links.push(link);
    this.events.push([
      "link-established",
      link.remoteIdentity?.identityHash ?? null,
    ]);
    link.addEventListener("resource", async (/** @type {any} */ event) => {
      const { resource } = event.detail;
      try {
        await resource.whenComplete();
        await this._ingestResource(resource, link);
      } catch {
        this.events.push(["resource-failed", null]);
      }
    });
    // opportunistic drain over this link, in both directions (§4.1)
    this.drain(link).catch(() => {});
  }

  /**
   * True when an established link's identified peer matches
   * *destinationHash* — a multi-peer node dials each peer independently,
   * so "some link exists" must not suppress dials to the others. Mirrors
   * the Python `Transport.has_link_to` and the C++ `linkedTo` helper.
   *
   * @param {string|Uint8Array} destinationHash the peer's transport
   *        destination hash (hex string or 16 bytes)
   * @returns {boolean}
   */
  hasLinkTo(destinationHash) {
    const wanted = dialKey(destinationHash);
    for (const link of this.links) {
      const remote = link?.remoteIdentity;
      if (!remote) continue;
      if (bytesToHex(transportDestinationHash(remote.identityHash)) === wanted)
        return true;
    }
    return false;
  }

  /**
   * True when *destinationHash* was dialled within *windowMs* — pending
   * link requests need no re-dial spam; RNS times them out on its own.
   * Mirrors the Python `Transport.recently_dialled`.
   *
   * @param {string|Uint8Array} destinationHash
   * @param {number} [windowMs]
   * @returns {boolean}
   */
  recentlyDialled(destinationHash, windowMs = 60000) {
    const last = this.dialAttempts.get(dialKey(destinationHash));
    if (last === undefined) return false;
    return performance.now() - last < windowMs;
  }

  /**
   * True when a path request for *destinationHash* went out within
   * *windowMs* — path requests are proof-of-work stamped on RNS >= 1.6.2,
   * so one per peer per window is the ceiling.
   *
   * @param {string|Uint8Array} destinationHash
   * @param {number} [windowMs]
   * @returns {boolean}
   */
  recentlyRequestedPath(destinationHash, windowMs = PATH_REQUEST_WINDOW_MS) {
    const last = this.pathRequests.get(dialKey(destinationHash));
    if (last === undefined) return false;
    return performance.now() - last < windowMs;
  }

  /** @private @param {any} link @returns {Uint8Array|null} */
  _senderHash(link) {
    // Responder side: the peer attested via LINKIDENTIFY (link.identify).
    // Initiator side: the link was established to `destination.identity`,
    // so resources and responses over it come from that identity.
    return (
      link?.remoteIdentity?.identityHash ??
      link?.destination?.identity?.identityHash ??
      null
    );
  }

  /**
   * @private @param {Uint8Array} data
   * @returns {Promise<any|null>}
   */
  async _ingest(data) {
    try {
      const envelope = await this.spool.receive(data);
      this.events.push(["received", envelope.id]);
      return envelope;
    } catch (error) {
      if (!(error instanceof EnvelopeError)) throw error;
      this.events.push(["malformed", String(error)]);
      return null;
    }
  }

  /**
   * @private @param {Uint8Array|null} senderHash
   * @returns {Promise<import('./dispatcher.js').Receipt[]>}
   */
  _dispatch(senderHash, senderDestinationHash) {
    if (!this.dispatcher) return Promise.resolve([]);
    return this.dispatcher.processRx({ senderHash, senderDestinationHash });
  }

  /**
   * Handle a small control job pushed via link.request (§4.1). The link
   * the REQUEST arrived on is passed through by the request dispatcher —
   * the sender must be authorized against *that* link's attested
   * identity, never another concurrent link's (a node with several peers
   * would otherwise attribute a job to the wrong sender).
   *
   * @private @param {Uint8Array} data @param {any} link
   * @returns {Promise<Uint8Array>}
   */
  async _execRequest(data, link) {
    const senderHash = this._senderHash(link);
    const envelope = await this._ingest(data);
    if (envelope === null) {
      return ENCODER.encode("rejected:malformed");
    }
    const receipts = await this._dispatch(
      senderHash,
      await _remoteDestinationHash(link),
    );
    await emitAcknowledgements(this.spool, receipts, this.identity.identityHash, {
      now: this._time(),
    });
    if (receipts.length && receipts[0].status === "delivered") {
      return ENCODER.encode(`accepted:${envelope.id}`);
    }
    const reason =
      receipts.length && receipts[0].reason ? receipts[0].reason : "pending";
    return ENCODER.encode(`rejected:${reason}:${envelope.id}`);
  }

  /**
   * @private @param {any} resource @param {any} link
   */
  async _ingestResource(resource, link) {
    const senderHash = this._senderHash(link);
    const envelope = await this._ingest(resource.data);
    if (envelope !== null) {
      const receipts = await this._dispatch(senderHash, await _remoteDestinationHash(link));
      await emitAcknowledgements(this.spool, receipts, this.identity.identityHash, {
        now: this._time(),
      });
    }
  }

  /**
   * Send eligible tx/ jobs over an established link (§4.1). Returns the
   * list of job ids sent.
   *
   * @param {any} link
   * @param {{ timeoutMs?: number }} [options]
   * @returns {Promise<string[]>}
   */
  async drain(link, { timeoutMs = 30000 } = {}) {
    // drain runs from both the daemon loop and RNS callback contexts;
    // concurrent runs would race over the same rx/…tx/ files (double
    // send, removal between jobs() listing and read) — coalesce like
    // the Python dispatcher's _drain_lock: a drain already in progress
    // wins and the caller proceeds without sending
    if (this.#draining) return [];
    this.#draining = true;
    try {
      return await this.#drainLocked(link, { timeoutMs });
    } finally {
      this.#draining = false;
    }
  }

  async #drainLocked(link, { timeoutMs = 30000 } = {}) {
    for (const envelope of await this.spool.purgeExpired(this._time())) {
      if (envelope.hasFlag("report-del")) {
        await this.spool.enqueue(
          buildReport(envelope, "expired", this.identity.identityHash, {
            now: this._time(),
          }),
        );
      }
    }
    const remoteHash = await _remoteDestinationHash(link);
    /** @type {string[]} */
    const sent = [];
    let aSent = 0;
    for (const { envelope, path } of await this.spool.jobs("tx")) {
      // destination-aware routing: a node with several links (sync peer +
      // gateway) offers each job only to the link it is addressed to
      if (remoteHash && envelope.fields.dst !== bytesToHex(remoteHash))
        continue;
      if (!isEligible(envelope.grade, this.maxGrade)) continue;
      // Drain fairness: priority-then-FIFO order lets a steady stream of
      // grade-A traffic (periodic manifests) starve grade-G bulk (deltas,
      // batches) indefinitely. Flash (0) is never budgeted; grade-A is
      // capped per drain pass so the pass reaches grade G.
      if (envelope.grade === "A" && aSent >= A_GRADE_BUDGET) continue;
      let data;
      try {
        data = await this.spool.fs.readFile(path);
      } catch (error) {
        // another consumer removed the job between jobs() and this read
        if (error?.code === "ENOENT") continue;
        throw error;
      }
      if (this.maxBytes !== null && data.length > this.maxBytes) continue;
      if (data.length <= SMALL_JOB_BYTES) {
        const delivered = await this._requestExec(link, data, timeoutMs);
        if (!delivered) continue;
        if (envelope.grade === "A") aSent += 1;
        // the synchronous request ack is itself the acceptance (§4.1);
        // no custody copy needed regardless of flags
      } else {
        const delivered = await this._sendResource(link, data);
        if (!delivered) continue;
        if (envelope.hasFlag("custody")) {
          // the receiver's CCS (§4.2) clears the custody copy once the
          // job lands; until then it is retained here
          await this.spool.toCustody(envelope);
          sent.push(envelope.id);
          this.events.push(["sent", envelope.id]);
          continue;
        }
      }
      await this.spool.fs.unlink(path);
      sent.push(envelope.id);
      this.events.push(["sent", envelope.id]);
    }
    return sent;
  }

  /**
   * Requeue `custody/` jobs unacknowledged past the retry timeout (§4.2).
   *
   * @param {number} [timeout]
   * @returns {Promise<import('./envelope.js').Envelope[]>}
   */
  async retryCustody(timeout) {
    return this.spool.retryStaleCustody(this._time(), timeout ?? this.custodyRetry);
  }

  /**
   * @private @param {any} link @param {Uint8Array} data @param {number} timeoutMs
   * @returns {Promise<boolean>}
   */
  async _requestExec(link, data, timeoutMs) {
    try {
      const response = await link.request(EXEC_PATH, data, {
        timeout: timeoutMs,
      });
      const text =
        response instanceof Uint8Array
          ? DECODER.decode(response)
          : String(response ?? "");
      return text.startsWith("accepted:");
    } catch {
      return false; // inactive link / send failure / timeout
    }
  }

  /**
   * @private @param {any} link @param {Uint8Array} data
   * @returns {Promise<boolean>}
   */
  async _sendResource(link, data) {
    try {
      const resource = new Resource({ link, data });
      await resource.advertise();
      await resource.whenComplete();
      return true;
    } catch {
      return false;
    }
  }
}

/**
 * Dial-attempt map key: lowercase hex for both hex strings and byte
 * arrays, so the daemon loop's peer value (bytes) and the gateway's
 * (--peer hex) share one key shape.
 *
 * @param {string|Uint8Array} hash
 * @returns {string}
 */
function dialKey(hash) {
  if (typeof hash === "string") return hash.toLowerCase();
  return bytesToHex(hash);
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

/**
 * @param {string} hex
 * @returns {Uint8Array}
 */
function hexToBytes(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

/**
 * The `rrcp.transport` destination hash for an identity hash, mirroring
 * the Python `Destination.hash_from_name_and_identity` derivation:
 * SHA256(SHA256(name)[:10] || identityHash)[:16]. Exported for the CLI
 * provisioning tool, which must print the same hash peers use as their
 * `--peer` value before either daemon boots.
 *
 * @param {Uint8Array} identityHash
 * @returns {Uint8Array}
 */
export function transportDestinationHash(identityHash) {
  const nameBytes = ENCODER.encode("rrcp.transport");
  const nameHash = hexToBytes(sha256Hex(nameBytes)).subarray(0, 10);
  const combined = new Uint8Array(nameHash.length + identityHash.length);
  combined.set(nameHash, 0);
  combined.set(identityHash, nameHash.length);
  return hexToBytes(sha256Hex(combined)).subarray(0, 16);
}

/**
 * @param {any} link
 * @returns {Promise<Uint8Array|null>}
 */
async function _remoteDestinationHash(link) {
  const remote = link?.remoteIdentity;
  if (!remote) return null;
  return transportDestinationHash(remote.identityHash);
}
