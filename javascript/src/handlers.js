// Daemon handler wiring — §6.2 verb loop over one spool.
//
// Canonical implementation: python/rrcp/cli.py `build_handlers`. The
// returned handlers enqueue reply jobs (sync-pull on manifest pulls,
// sync-delta replies and scan-changed pushes) into the local spool,
// where the transport drains them over whichever link exists —
// including the inbound link the peer opened — so a single link
// carries the full bidirectional verb flow. Reply jobs are addressed
// to the *sender of the triggering job* (its envelope `src`), so they
// work over any inbound link regardless of any configured peer.

import {
  MissingCapError,
  RELATION_READ,
  RELATION_WRITE,
  ShareAuthority,
} from "./auth.js";
import { ssrfCheckUrl, writeFetchJob } from "./content.js";
import { buildLxmHandler } from "./commands/lxm.js";
import { parseCcs } from "./custody.js";
import { Envelope } from "./envelope.js";

/** One week (§3.1 ttl default for daemon-issued jobs). */
export const DEFAULT_TTL = 604800;

/**
 * Routable destination for a reply to `envelope`: the sender's transport
 * destination hash when the convergence layer provided one, else the
 * sender identity hash (out-of-band ingest).
 *
 * @param {any} envelope
 * @param {{ senderDestinationHash?: Uint8Array|null }|undefined} context
 * @returns {Uint8Array}
 */
function senderDestination(envelope, context) {
  if (context?.senderDestinationHash) return context.senderDestinationHash;
  return hexToBytes(envelope.fields.src);
}

/**
 * Build one sync-manifest job toward `peerHash`, bumping the share seq
 * (mirrors python/rrcp/cli.py manifest_envelope).
 *
 * @param {import('./sync/engine.js').SyncEngine} engine
 * @param {ShareAuthority} authority
 * @param {Uint8Array} identityHash
 * @param {Uint8Array} peerHash
 * @returns {Promise<Envelope>}
 */
async function manifestEnvelope(engine, authority, identityHash, peerHash) {
  const baseSeq = engine.index.seq;
  engine.index.bumpSeq();
  const envelope = new Envelope(
    {
      v: "1",
      id: randomId(),
      grade: "A",
      src: bytesToHex(identityHash),
      dst: bytesToHex(peerHash),
      created: String(Math.trunc(Date.now() / 1000)),
      ttl: String(DEFAULT_TTL),
      cmd: "sync-manifest",
      args: `share=${engine.index.share} base_seq=${baseSeq} new_seq=${engine.index.seq}`,
      cap: await authority.mint(RELATION_WRITE, identityHash),
    },
    engine.manifestPayload(),
  );
  return envelope;
}

/** One §6 named share wired into a daemon: its sync engine and the cap
 * authority used to mint (or replay provisioned) tokens for it. */
export class ShareMount {
  /**
   * @param {import('./sync/engine.js').SyncEngine} engine
   * @param {ShareAuthority} authority
   */
  constructor(engine, authority) {
    this.engine = engine;
    this.authority = authority;
  }

  /** @returns {string} */
  get share() {
    return this.engine.index.share;
  }
}

/**
 * Wire the allowlisted §6.2 handlers to reply-job enqueueing.
 *
 * @param {Record<string, ShareMount>} mounts share name → mount; handlers
 *        route by the envelope's `share` arg (§6 named-share dispatch): an
 *        unknown share is rejected, and the §5 Dacar authorization has
 *        already evaluated the job against the claimed `rrcp:sync:<share>`
 * @param {import('./spool.js').Spool} spool
 * @param {Uint8Array} identityHash this node's identity hash (envelope src)
 * @param {{ ttl?: number, now?: number|(() => number), policy?: import('./auth.js').SharePolicy|null, identity?: import('@reticulum/core').Identity|null, identityResolver?: (sourceHash: Uint8Array) => Promise<any|null>|any|null }} [options]
 *        When `policy` and `identity` are provided the §9 `cmd=lxm`
 *        sealed-paper handler is also allowlisted: it unseals with the
 *        node's own RNS identity and merges verified deltas into `policy`.
 */
export function buildHandlers(mounts, spool, identityHash, options = {}) {
  const ttl = options.ttl ?? DEFAULT_TTL;

  /** @returns {number} */
  function time() {
    const now = options.now;
    if (now === undefined || now === null) return Math.trunc(Date.now() / 1000);
    if (typeof now === "function") return Math.trunc(now());
    return Math.trunc(now);
  }

  /**
   * @param {string} cmd
   * @param {string} grade
   * @param {Uint8Array} payload
   * @param {string} relation
   * @param {Uint8Array} dstHash
   * @returns {Promise<void>}
   */
  async function enqueue(mount, cmd, grade, payload, relation, dstHash) {
    const created = time();
    const envelope = new Envelope(
      {
        v: "1",
        id: randomId(),
        grade,
        src: bytesToHex(identityHash),
        dst: bytesToHex(dstHash),
        created: String(created),
        ttl: String(ttl),
        cmd,
        args: `share=${mount.engine.index.share}`,
        cap: await mount.authority.mint(relation, identityHash),
      },
      payload,
    );
    await spool.enqueue(envelope);
  }

  /**
   * Route a job to its mounted share, rejecting unknown ones. The
   * dispatcher authorizes against the object the *envelope* claims
   * (`rrcp:sync:<share>`), so a peer with a legitimate write grant on
   * one mounted share could otherwise push into a different mounted
   * share. Every job must name a share this node actually mounts.
   *
   * @param {Record<string, string>} args
   * @returns {ShareMount}
   */
  function mountFor(args) {
    const claimed = args.share;
    const mount = mounts[claimed];
    if (mount === undefined) {
      const mounted = Object.keys(mounts).sort().join(", ") || "none";
      throw new Error(
        `share mismatch: this node mounts ${mounted}, not ${claimed}`,
      );
    }
    return mount;
  }

  const handlers = {
    /**
     * @param {any} envelope
     * @param {Record<string, string>} _args
     */
    "sync-manifest": async (envelope, args, context) => {
      const mount = mountFor(args);
      const engine = mount.engine;
      const decision = await engine.receiveManifest(envelope.payload);
      const replyTo = senderDestination(envelope, context);
      if (decision.pull.length) {
        const pullPayload = new TextEncoder().encode(
          `${decision.pull.join("\n")}\n`,
        );
        await enqueue(
          mount,
          "sync-pull",
          "A",
          pullPayload,
          RELATION_READ,
          replyTo,
        );
      }
      if (decision.delta.length) {
        await enqueue(
          mount,
          "sync-delta",
          "G",
          decision.delta,
          RELATION_WRITE,
          replyTo,
        );
      }
      if (!args.no_ack) {
        // answer with our own manifest so the sender discovers local-only
        // edits; flagged no_ack=1 so the exchange terminates. A read-only
        // mount cannot mint the reply's write cap: skip the reply (the
        // pull/delta answers above already went out).
        try {
          const reply = await manifestEnvelope(
            engine,
            mount.authority,
            identityHash,
            replyTo,
          );
          reply.fields.args += " no_ack=1";
          await spool.enqueue(reply);
        } catch (error) {
          if (!(error instanceof MissingCapError)) throw error;
        }
      }
    },

    /**
     * Apply a content-sync batch into the local content store
     * (profiles/content-sync.md §4.1); the §5 authorization has already
     * verified the sender's write grant on the collection object.
     *
     * @param {any} envelope
     */
    "content-sync": options.contentStore
      ? async (envelope) => {
          const stats = await options.contentStore.applyBatch(envelope.payload);
          process.stderr.write(
            `rrcpd: content-sync ${stats.slots} slots, ${stats.items} items,` +
              ` ${stats.articles} articles, ${stats.stale} stale,` +
              ` ${stats.invalid} invalid\n`,
          );
        }
      : undefined,

    /**
     * The §4.3 demand-driven fetch: the §5 execute authorization has
     * already run; SSRF-guard the URL and drop a validated job file
     * into the gateway's inbox — never an envelope (D14). Fulfillment
     * is asynchronous: the result arrives as ordinary content-sync
     * delivery.
     *
     * @param {any} envelope
     * @param {Record<string, string>} args
     */
    "content-fetch": options.fetchInbox
      ? async (envelope, args) => {
          const url = args.url ?? "";
          const kind = args.kind ?? "article";
          await ssrfCheckUrl(url);
          const path = await writeFetchJob(options.fetchInbox, url, kind);
          process.stderr.write(
            `rrcpd: content-fetch queued ${url} as ${path.split("/").pop()}\n`,
          );
        }
      : undefined,

    /**
     * @param {any} envelope
     * @param {Record<string, string>} _args
     */
    "sync-pull": async (envelope, args, context) => {
      const mount = mountFor(args);
      const paths = new TextDecoder()
        .decode(envelope.payload)
        .split("\n")
        .filter((path) => path);
      const delta = await mount.engine.buildPullDelta(paths);
      if (delta.length) {
        await enqueue(
          mount,
          "sync-delta",
          "G",
          delta,
          RELATION_WRITE,
          senderDestination(envelope, context),
        );
      }
    },

    /**
     * @param {any} envelope
     * @param {Record<string, string>} _args
     */
    "sync-delta": async (envelope, args, _context) => {
      const mount = mountFor(args);
      await mount.engine.applyDelta(envelope.payload);
    },

    /**
     * Reconcile our `custody/` queue against a received CCS (§4.2).
     * Only jobs actually addressed to the CCS sender are cleared, so a
     * hostile peer cannot wave away custody for jobs bound elsewhere:
     * the custody envelope's `dst` must match the attested sender's
     * transport destination hash (link bearers) or the CCS `src`
     * (self-attested physical-media bearers, §4.3). Terminal rejections
     * clear the queue too — retrying a cap-denied or handler-error job
     * is pointless.
     *
     * @param {any} envelope
     * @param {Record<string, string>} _args
     * @param {{ senderHash?: Uint8Array|null, senderDestinationHash?: Uint8Array|null }} context
     */
    "rrcp-ccs": async (envelope, _args, context) => {
      if (
        context?.senderHash &&
        envelope.fields.src !== bytesToHex(context.senderHash)
      ) {
        // the record did not originate with the peer that sent it
        return;
      }
      const dstHex = context?.senderDestinationHash
        ? bytesToHex(context.senderDestinationHash)
        : envelope.fields.src;
      const { accepted, rejected } = parseCcs(envelope.payload);
      const wanted = new Set([...accepted, ...rejected.map(([id]) => id)]);
      const ours = (await spool.jobs("custody"))
        .filter(
          (job) =>
            job.envelope.fields.dst === dstHex && wanted.has(job.envelope.id),
        )
        .map((job) => job.envelope.id);
      await spool.clearCustody(ours);
    },

    /**
     * Accept a disposition report (§3.1). The dispatcher's xferlog
     * already accounts the record; nothing further to do.
     *
     * @param {any} _envelope
     */
    "rrcp-report": async (_envelope) => {},
  };

  if (options.policy && options.identity) {
    handlers.lxm = buildLxmHandler(options.policy, options.identity, {
      identityResolver: options.identityResolver,
    });
  }
  return handlers;
}

/** @returns {string} */
function randomId() {
  return globalThis.crypto.randomUUID().replace(/-/g, "").slice(0, 8);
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
 * @param {Uint8Array} bytes
 * @returns {string}
 */
function bytesToHex(bytes) {
  let hex = "";
  for (const byte of bytes) hex += byte.toString(16).padStart(2, "0");
  return hex;
}
