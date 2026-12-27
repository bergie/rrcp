// `rrcp-gateway` — an internet-connected remote-execution node.
//
// Node-side only. Mirrors python/rrcp/gateway.py: runs the transport,
// dispatcher, and a set of allowlisted remote-execution commands (e.g.
// `rss-fetch`), without participating in folder sync — it has no share
// root of its own and sends no manifests. Nodes address jobs to its
// announced transport destination hash; replies are addressed back to
// each job's sender and ride whichever link exists — including the link
// the requesting node opened. Provisioning (owner key + salt) matches
// `rrcpd`.

import process from "node:process";
import os from "node:os";
import { join } from "node:path";
import { randomUUID } from "node:crypto";

import { Reticulum, setLogLevel } from "@reticulum/core";
import { FileStorageAdapter, useNodeStamper } from "@reticulum/node";
import {
  ownerHashFromPublicKey,
  parseCaps,
  ProvisionedCaps,
  ShareAuthority,
  SharePolicy,
} from "../auth.js";
import { Dispatcher } from "../dispatcher.js";
import { Envelope } from "../envelope.js";
import { buildHandlers } from "../handlers.js";
import { Spool } from "../spool.js";
import { SyncEngine } from "../sync/engine.js";
import { SyncIndex } from "../sync/index.js";
import { Transport } from "../transport.js";
import { makeRssFetchHandler } from "../commands/rss.js";
import { bytesToHex, hexToBytes, isHex, CliError, parseArgs } from "./args.js";
import { loadIdentityFile } from "./identity.js";
import { attachInterfaces } from "./interfaces.js";
import { ShareMount } from "./mount.js";
import { resolveOwner } from "./owner.js";

/**
 * @param {string[]} [argv]
 * @returns {Promise<number>}
 */
export async function main(argv = process.argv.slice(2)) {
  try {
    const parsed = parseArgs(argv, {
      spool: { type: "string" },
      share: { type: "string" },
      node: { type: "string" },
      identity: { type: "string" },
      "owner-key": { type: "string" },
      "owner-public-key": { type: "string" },
      cap: { type: "string", repeat: true },
      salt: { type: "string" },
      peer: { type: "string" },
      "rns-config": { type: "string" },
      command: { type: "string", repeat: true },
      tcp: { type: "string", repeat: true },
      "tcp-listen": { type: "string", repeat: true },
      "no-stamps": { type: "boolean" },
    });
    const options = { share: "notes", ...parsed.values };
    validate(options, parsed);
    await runGateway(options, parsed);
    return 0;
  } catch (error) {
    process.stderr.write(`rrcp-gateway: ${error.message}\n`);
    return 2;
  }
}

/**
 * @param {Record<string, string|number|boolean>} options
 * @param {{ collect: Record<string, string[]>, rest: string[] }} parsed
 */
function validate(options, parsed) {
  if (!options.spool) throw new CliError("--spool is required");
  if (!options.node) throw new CliError("--node is required");
  if (!options.identity) throw new CliError("--identity is required");
  const ownerKey = options["owner-key"];
  const ownerPublicKey = options["owner-public-key"];
  if (!ownerKey && !ownerPublicKey) {
    throw new CliError("one of --owner-key, --owner-public-key is required");
  }
  if (ownerKey && ownerPublicKey) {
    throw new CliError("--owner-key and --owner-public-key are mutually exclusive");
  }
  if (!options.salt) throw new CliError("--salt is required");
  if (!isHex(String(options.salt))) throw new CliError("--salt must be hex");
  if (String(options.salt).length !== 64) {
    throw new CliError("--salt must be 64 hex chars (32 bytes)");
  }
  if (options.peer !== undefined) {
    if (!isHex(String(options.peer))) throw new CliError("--peer must be hex");
    if (String(options.peer).length !== 32) {
      throw new CliError("--peer must be a 32-hex-char transport destination hash");
    }
  }
  if (ownerPublicKey) {
    if (!isHex(String(ownerPublicKey))) throw new CliError("--owner-public-key must be hex");
    if (String(ownerPublicKey).length !== 128) {
      throw new CliError(
        "--owner-public-key must be a 64-byte RNS public key (128 hex chars)",
      );
    }
  }
  parseCaps(parsed.collect.cap ?? []);
  for (const command of parsed.collect.command ?? []) {
    if (command !== "rss-fetch") {
      throw new CliError(
        `unsupported --command: ${command} (available: rss-fetch)`,
      );
    }
  }
  if (parsed.rest.length) {
    throw new CliError(`unrecognized arguments: ${parsed.rest.join(" ")}`);
  }
}

/**
 * @param {Record<string, string|number|boolean>} options
 * @param {{ collect: Record<string, string[]> }} parsed
 * @returns {Promise<{
 *   spool: Spool, transport: Transport, identity: any, peerHash: Uint8Array|null
 * }>}
 */
async function buildGateway(options, parsed) {
  setLogLevel(process.env.RRCP_LOG_LEVEL ?? "error");
  const rnsDir = options["rns-config"]
    ? String(options["rns-config"])
    : join(os.homedir(), ".reticulum", "storage");
  // Fast stamp engine before the Reticulum exists (see rrcpd.js: the RNS
  // 1.6.2 announce PoW must not mine inline on the WebCrypto default engine).
  useNodeStamper();
  const rns = new Reticulum({
    storageAdapter: new FileStorageAdapter(rnsDir),
    logLevel: process.env.RRCP_LOG_LEVEL ?? "error",
  });
  await attachInterfaces(rns, {
    tcp: parsed.collect.tcp ?? [],
    tcpListen: parsed.collect["tcp-listen"] ?? [],
  });

  const spool = new Spool(String(options.spool));
  const identity = await loadIdentityFile(String(options.identity));
  if (identity === null) {
    throw new CliError(`cannot load RNS identity file: ${options.identity}`);
  }
  const salt = hexToBytes(String(options.salt));
  const share = String(options.share);
  const capList = parsed.collect.cap ?? [];
  const { unlabeled, labeled } = parseCaps(capList);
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
    const ownerHash = await ownerHashFromPublicKey(ownerPublicKey);
    // the gateway mounts a single share; accept unlabeled provisions
    // plus any labeled for this share (labeled wins)
    const caps = { ...(labeled[share] ?? {}) };
    for (const [relation, token] of Object.entries(unlabeled)) {
      caps[relation] ??= token;
    }
    authority = await ProvisionedCaps.create(
      ownerHash,
      salt,
      ownerPublicKey,
      identity.identityHash,
      { share, caps },
    );
  }
  // the gateway mounts the sync handlers over a null share (an empty
  // scratch root): syncing peers' manifests get proper reply-manifests,
  // and the gateway can even participate as an empty node
  const scratchRoot = join(spool.root, "gateway-share");
  await import("node:fs/promises").then((fs) => fs.mkdir(scratchRoot, { recursive: true }));
  const fs = (await import("../fs/node.js")).nodeFs;
  const index = new SyncIndex(share, scratchRoot, String(options.node));
  const engine = new SyncEngine(index, scratchRoot, fs);
  const handlers = buildHandlers(
    { [share]: new ShareMount(engine, authority) },
    spool,
    identity.identityHash,
  );
  const commands = parsed.collect.command ?? [];
  if (commands.includes("rss-fetch")) {
    handlers["rss-fetch"] = makeRssFetchHandler(
      spool,
      authority,
      identity.identityHash,
      {
        nodeName: String(options.node),
        stateDir: join(spool.root, "state"),
      },
    );
  }
  const { ownerHash, ownerPublicKey } = await resolveOwner(options);
  const policy = new SharePolicy(ownerHash, salt, ownerPublicKey);
  const dispatcher = new Dispatcher(spool, policy, handlers);
  const transport = await Transport.create({
    identity,
    spool,
    dispatcher,
    rns,
    stamps: !options["no-stamps"],
  });
  const peerHash = options.peer ? hexToBytes(String(options.peer)) : null;
  return { spool, transport, identity, peerHash };
}

/**
 * @param {Record<string, string|number|boolean>} options
 * @param {{ collect: Record<string, string[]> }} parsed
 */
async function runGateway(options, parsed) {
  const { spool, transport, peerHash } = await buildGateway(options, parsed);
  await transport.announce();
  process.stderr.write(
    `rrcp-gateway: announcing ${bytesToHex(transport.destinationHash)}\n`,
  );
  const commands = parsed.collect.command ?? [];
  if (commands.length === 0) {
    process.stderr.write("rrcp-gateway: no --command given; acting as a relay only\n");
  }

  let nextAnnounce = 0;
  let nextConnect = 0;
  let nextSeenPrune = 0;
  process.on("SIGINT", () => {
    process.stderr.write("rrcp-gateway: shutting down\n");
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
    if (peerHash && now >= nextConnect) {
      // an established link to a relay client must not starve the peer
      // dial, and a pending dial (within the retry window) needs no spam
      if (!transport.hasLinkTo(peerHash) && !transport.recentlyDialled(peerHash)) {
        try {
          await transport.connect(peerHash);
        } catch (error) {
          process.stderr.write(`rrcp-gateway: ${error.message}\n`);
        }
      }
      nextConnect = now + 5000;
    }
    for (const link of transport.links) {
      await transport.drain(link);
    }
    await transport.retryCustody();
    await sleep(200);
  }
}

/** @returns {Promise<void>} */
function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
