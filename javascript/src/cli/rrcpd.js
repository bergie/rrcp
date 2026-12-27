// `rrcpd` — RRCP spool scheduler, transport daemon, and execution
// dispatcher (SPEC.md §2 companion tooling, `uucico` + `uuxqt` roles).
//
// Node-side only. Mirrors python/rrcp/cli.py: one process syncs several
// shares over a single RNS identity, destination, and spool. RNS is
// booted with a storage directory (--rns-config, default the RNS
// standard location) and TCP client interfaces are attached explicitly
// with --tcp host:port — reticulum-js has no interface-config reader, so
// explicit flags replace Python's configdir discovery.

import { randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdir } from "node:fs/promises";
import os from "node:os";
import { join } from "node:path";
import process from "node:process";

import { Reticulum, setLogLevel } from "@reticulum/core";
import { FileStorageAdapter, useNodeStamper } from "@reticulum/node";

import {
  MissingCapError,
  ownerHashFromPublicKey,
  ProvisionedCaps,
  parseCaps,
  RELATION_WRITE,
  ShareAuthority,
  SharePolicy,
} from "../auth.js";
import { ContentStore } from "../content.js";
import { Dispatcher } from "../dispatcher.js";
import { nodeFs } from "../fs/node.js";
import { policyFromSpool } from "../provisioning.js";
import { Envelope } from "../envelope.js";
import { buildHandlers } from "../handlers.js";
import { Spool } from "../spool.js";
import { SyncEngine } from "../sync/engine.js";
import { SyncIndex } from "../sync/index.js";
import { Transport } from "../transport.js";
import {
  bytesToHex,
  CliError,
  hexToBytes,
  isHex,
  parseArgs,
  withDefaults,
} from "./args.js";
import { loadIdentityFile } from "./identity.js";
import { attachInterfaces } from "./interfaces.js";
import { ShareMount } from "./mount.js";
import { resolveOwner } from "./owner.js";
import { parseShareConfig } from "./shares.js";

const DEFAULT_TTL = 604800;
const DEFAULT_INTERVAL = 30;

/**
 * @param {string[]} [argv]
 * @returns {Promise<number>}
 */
export async function main(argv = process.argv.slice(2)) {
  try {
    const parsed = parseArgs(argv, {
      spool: { type: "string" },
      config: { type: "string" },
      share: { type: "string" },
      "share-root": { type: "string" },
      node: { type: "string" },
      identity: { type: "string" },
      "owner-key": { type: "string" },
      "owner-public-key": { type: "string" },
      cap: { type: "string", repeat: true },
      salt: { type: "string" },
      peer: { type: "string" },
      "rns-config": { type: "string" },
      "content-root": { type: "string" },
      "fetch-inbox": { type: "string" },
      "max-file-bytes": { type: "number" },
      interval: { type: "number" },
      tcp: { type: "string", repeat: true },
      "tcp-listen": { type: "string", repeat: true },
      "no-stamps": { type: "boolean" },
      quiet: { type: "boolean" },
    });
    const options = withDefaults(parsed.values, {
      interval: DEFAULT_INTERVAL,
    });
    await validateAndRun(options, parsed);
    return 0;
  } catch (error) {
    process.stderr.write(`rrcpd: ${error.message}\n`);
    return 2;
  }
}

/**
 * @param {Record<string, string|number|boolean>} options
 * @param {{ collect: Record<string, string[]>, rest: string[] }} parsed
 */
async function validateAndRun(options, parsed) {
  if (!options.spool) throw new CliError("--spool is required");
  if (!options.node) throw new CliError("--node is required");
  if (!options.identity) throw new CliError("--identity is required");
  const ownerKey = options["owner-key"];
  const ownerPublicKey = options["owner-public-key"];
  if (!ownerKey && !ownerPublicKey) {
    throw new CliError("one of --owner-key, --owner-public-key is required");
  }
  if (ownerKey && ownerPublicKey) {
    throw new CliError(
      "--owner-key and --owner-public-key are mutually exclusive",
    );
  }
  if (!options.salt) throw new CliError("--salt is required");
  if (!isHex(String(options.salt))) throw new CliError("--salt must be hex");
  if (String(options.salt).length !== 64) {
    throw new CliError("--salt must be 64 hex chars (32 bytes)");
  }
  if (options.peer !== undefined) {
    if (!isHex(String(options.peer))) throw new CliError("--peer must be hex");
    if (String(options.peer).length !== 32) {
      throw new CliError(
        "--peer must be a 32-hex-char transport destination hash",
      );
    }
  }
  if (ownerPublicKey) {
    if (!isHex(String(ownerPublicKey)))
      throw new CliError("--owner-public-key must be hex");
    if (String(ownerPublicKey).length !== 128) {
      throw new CliError(
        "--owner-public-key must be a 64-byte RNS public key (128 hex chars)",
      );
    }
  }
  parseCaps(parsed.collect.cap ?? []);
  if (parsed.rest.length) {
    throw new CliError(`unrecognized arguments: ${parsed.rest.join(" ")}`);
  }
  if (options.config && options.share) {
    throw new CliError("--config and --share are mutually exclusive");
  }
  if (options.config && options["max-file-bytes"] !== undefined) {
    throw new CliError(
      "--max-file-bytes applies only to the one-share shorthand",
    );
  }
  if (!options.config) {
    if (!options.share) throw new CliError("--share is required (or --config)");
    if (!options["share-root"]) {
      throw new CliError("--share-root is required with --share");
    }
  }
  await runDaemon(options, parsed);
}

/**
 * @param {Record<string, string|number|boolean>} options
 * @param {{ collect: Record<string, string[]>, rest: string[] }} parsed
 */
async function runDaemon(options, parsed) {
  setLogLevel(process.env.RRCP_LOG_LEVEL ?? "error");
  const rnsDir = options["rns-config"]
    ? String(options["rns-config"])
    : join(os.homedir(), ".reticulum", "storage");
  // Install @reticulum/node's fast stamp engine before the Reticulum exists:
  // with the RNS 1.6.2 stamp defaults the first announce of a destination
  // mines a one-shot PoW stamp that would otherwise run inline on the
  // WebCrypto default engine for minutes and freeze the daemon. The node
  // engine mines in a worker thread; the destination stamp store persists
  // it per destination ("slow first boot, free after").
  useNodeStamper();
  const rns = new Reticulum({
    storageAdapter: new FileStorageAdapter(rnsDir),
    logLevel: process.env.RRCP_LOG_LEVEL ?? "error",
  });

  const identity = await loadIdentityFile(String(options.identity));
  if (identity === null) {
    throw new CliError(`cannot load RNS identity file: ${options.identity}`);
  }
  await attachInterfaces(rns, {
    tcp: parsed.collect.tcp ?? [],
    tcpListen: parsed.collect["tcp-listen"] ?? [],
  });

  const spool = new Spool(String(options.spool));
  const mounts = await buildMounts(
    options,
    spool,
    identity.identityHash,
    parsed.collect.cap ?? [],
  );
  const salt = hexToBytes(String(options.salt));
  const { ownerHash, ownerPublicKey } = await resolveOwner(options);
  // the spool's provisioning pair (§9.4) wins over CLI arguments when
  // present: the state files are the durable out-of-band provisioning
  const policy = await policyFromSpool(nodeFs, String(options.spool), {
    ownerHash,
    salt,
    ownerPublicKey,
    identityHash: identity.identityHash,
  });
  const contentRoot =
    options["content-root"] ?? join(String(options.spool), "content");
  const contentStore = new ContentStore(contentRoot);
  const handlers = buildHandlers(
    /** @type {Record<string, ShareMount>} */ (mounts),
    spool,
    identity.identityHash,
    {
      policy,
      identity,
      contentStore,
      fetchInbox: options["fetch-inbox"] ?? null,
    },
  );
  const dispatcher = new Dispatcher(spool, policy, handlers);
  const transport = await Transport.create({
    identity,
    spool,
    dispatcher,
    rns,
    stamps: !options["no-stamps"],
  });
  await transport.announce();
  process.stderr.write(
    `rrcpd: announcing ${bytesToHex(transport.destinationHash)}\n`,
  );

  let nextScan = 0;
  let nextAnnounce = 0;
  let nextConnect = 0;
  let nextSeenPrune = 0;
  process.on("SIGINT", () => {
    process.stderr.write("rrcpd: shutting down\n");
    process.exit(0);
  });
  for (;;) {
    const now = Date.now();
    if (now >= nextAnnounce) {
      await transport.announce();
      // Announce every five minutes: RNS path entries live for hours, and
      // re-announcing on every dial cycle (5s) hammers every receiver's
      // announce rate table until announces are rate-blocked — after
      // which paths expire with no refresh ever arriving, and new peers
      // cannot dial in at all. The first announce still runs on the first
      // cycle, so startup discovery is unchanged.
      nextAnnounce = now + 300000;
    }
    if (now >= nextSeenPrune) {
      await spool.pruneSeen(Math.trunc(Date.now() / 1000));
      nextSeenPrune = now + 3600000;
    }
    if (now >= nextConnect) {
      for (const mount of Object.values(mounts)) {
        if (mount.peer === null) continue;
        // multi-peer nodes dial each peer independently: an established
        // link to one peer must not suppress dials to the others, and a
        // pending dial (within the retry window) needs no spam
        if (transport.hasLinkTo(mount.peer)) continue;
        if (transport.recentlyDialled(mount.peer)) continue;
        try {
          await transport.connect(mount.peer);
        } catch (error) {
          process.stderr.write(`rrcpd: ${error.message}\n`);
        }
        break; // one dial per cycle; connects self-heal
      }
      nextConnect = now + 5000;
    }
    if (transport.links.length > 0 && now >= nextScan) {
      for (const mount of Object.values(mounts)) {
        const peerHash = mount.peer;
        const result = await mount.engine.scan();
        if (result.changed.length > 0 && peerHash) {
          const payload = await mount.engine.buildPushDelta(result.changed);
          if (payload.length > 0) {
            await enqueueDelta(
              spool,
              mount.authority,
              identity.identityHash,
              peerHash,
              mount.share,
              payload,
            );
            process.stderr.write(
              `rrcpd: queued ${result.changed.length} changed entries for ${mount.share}\n`,
            );
          }
        } else if (result.changed.length > 0) {
          process.stderr.write(
            `rrcpd: local changes pending in ${mount.share} but no --peer configured; run with --peer to push proactively\n`,
          );
        }
        if (peerHash) {
          // a periodic manifest keeps both sides discovering one-sided
          // changes even without local edits; each carries fresh
          // base_seq/new_seq args so §5 replay dedup never swallows it.
          // A read-only mount (no provisioned write cap) cannot mint the
          // manifest's cap; skipping keeps the daemon alive — discovery
          // for such mounts is the writer's job
          try {
            await spool.enqueue(
              await manifestEnvelope(
                mount.engine,
                mount.authority,
                identity.identityHash,
                peerHash,
              ),
            );
          } catch (error) {
            if (!(error instanceof MissingCapError)) throw error;
            process.stderr.write(
              `rrcpd: ${mount.share} is read-only; skipping proactive manifest\n`,
            );
          }
        }
      }
      nextScan = now + Number(options.interval) * 1000;
    }
    for (const link of transport.links) {
      await transport.drain(link);
    }
    // custody jobs unacknowledged past the retry timeout ride the next
    // drain again (§4.2); no link is needed to requeue them
    await transport.retryCustody();
    await sleep(200);
  }
}

/**
 * Wire the share set from --config (multi-share) or the
 * --share/--share-root one-share shorthand. Returns the
 * `{share: ShareMount}` map the handlers route over.
 *
 * @param {Record<string, string|number|boolean>} options
 * @param {Spool} spool
 * @param {Uint8Array} identityHash
 * @param {string[]} capList
 */
export async function buildMounts(options, spool, identityHash, capList) {
  const { shares: shareOptions, globalCaps } = options.config
    ? await parseShareConfig(String(options.config))
    : { shares: { [String(options.share)]: { root: String(options["share-root"]) } }, globalCaps: {} };
  const shareNames = Object.keys(shareOptions);
  const { unlabeled, labeled } = parseCaps(capList);
  const salt = hexToBytes(String(options.salt));
  const ownerHash = await resolveOwner(options).then((o) => o.ownerHash);
  if (Object.keys(unlabeled).length > 0 && shareNames.length > 1) {
    throw new CliError(
      "unlabeled --cap tokens are ambiguous with multiple shares; label them share/relation=TOKEN",
    );
  }
  const defaultPeer = options.peer ? hexToBytes(String(options.peer)) : null;
  /** @type {Record<string, ShareMount>} */
  const mounts = {};
  for (const [share, shareConfig] of Object.entries(shareOptions)) {
    const engine = await buildEngine(
      spool,
      share,
      shareConfig.root,
      String(options.node),
      shareConfig.max_file_bytes
        ? Number(shareConfig.max_file_bytes)
        : options["max-file-bytes"] !== undefined
          ? Number(options["max-file-bytes"])
          : undefined,
      shareConfig.ignore,
    );
    /** @type {ShareAuthority|ProvisionedCaps} */
    let authority;
    const ownerKey = options["owner-key"];
    if (ownerKey) {
      const ownerIdentity = await loadIdentityFile(String(ownerKey));
      if (ownerIdentity === null) {
        throw new CliError(`cannot load owner RNS identity file: ${ownerKey}`);
      }
      authority = new ShareAuthority(share, ownerIdentity, salt);
    } else {
      const ownerPublicKey = hexToBytes(String(options["owner-public-key"]));
      // config caps merge beneath the CLI tokens: per-share config
      // overrides the global [caps] defaults, CLI --cap overrides config
      const caps = {
        ...globalCaps,
        ...(shareConfig.caps ?? {}),
        ...(labeled[share] ?? {}),
      };
      if (Object.keys(unlabeled).length > 0 && shareNames.length === 1) {
        for (const [relation, token] of Object.entries(unlabeled)) {
          caps[relation] ??= token;
        }
      }
      authority = await ProvisionedCaps.create(
        ownerHash,
        salt,
        ownerPublicKey,
        identityHash,
        { share, caps },
      );
    }
    const peer = shareConfig.peer ? hexToBytes(shareConfig.peer) : defaultPeer;
    mounts[share] = new ShareMount(engine, authority, peer);
  }
  return mounts;
}

/**
 * Load or create one share's index and sync engine (§6.1 state).
 *
 * @param {Spool} spool
 * @param {string} share
 * @param {string} root
 * @param {string} nodeName
 * @param {number|undefined} maxFileBytes
 * @param {string|undefined} ignore
 */
async function buildEngine(spool, share, root, nodeName, maxFileBytes, ignore) {
  const fs = (await import("../fs/node.js")).nodeFs;
  const expand = (/** @type {string} */ path) =>
    path.startsWith("~") ? join(os.homedir(), path.slice(1)) : path;
  const resolvedRoot = expand(root);
  await mkdir(resolvedRoot, { recursive: true });
  const indexPath = join(spool.root, "state", `sync-${share}.ndb`);
  /** @type {SyncIndex} */
  let index;
  if (existsSync(indexPath)) {
    const text = await (await import("node:fs/promises")).readFile(
      indexPath,
      "utf-8",
    );
    index = SyncIndex.parse(text);
    // the persisted header records the saving node's name; this node's
    // own counter key must be its own --node name
    index.node = nodeName;
  } else {
    index = new SyncIndex(share, resolvedRoot, nodeName);
  }
  if (maxFileBytes !== undefined) {
    // explicit policy wins over the persisted header, and the next
    // persist() records the override
    index.maxFileBytes = maxFileBytes;
  }
  return new SyncEngine(index, resolvedRoot, fs, undefined, {
    persistPath: indexPath,
  });
}

/**
 * Build one proactive sync-manifest job toward `peerHash`, bumping the
 * share seq (mirrors python/rrcp/cli.py manifest_envelope).
 */
async function manifestEnvelope(engine, authority, identityHash, peerHash) {
  const baseSeq = engine.index.seq;
  engine.index.bumpSeq();
  await engine.persist();
  return new Envelope(
    {
      v: "1",
      id: randomUUID().replace(/-/g, "").slice(0, 8),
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
}

async function enqueueDelta(
  spool,
  authority,
  identityHash,
  peerHash,
  share,
  payload,
) {
  const envelope = new Envelope(
    {
      v: "1",
      id: randomUUID().replace(/-/g, "").slice(0, 8),
      grade: "G",
      src: bytesToHex(identityHash),
      dst: bytesToHex(peerHash),
      created: String(Math.trunc(Date.now() / 1000)),
      ttl: String(DEFAULT_TTL),
      cmd: "sync-delta",
      args: `share=${share}`,
      cap: await authority.mint(RELATION_WRITE, identityHash),
    },
    payload,
  );
  await spool.enqueue(envelope);
  return envelope;
}

/** @returns {Promise<void>} */
function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
