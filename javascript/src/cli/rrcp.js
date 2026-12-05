// `rrcp` — enqueue a job into the local spool (SPEC.md §2 companion tooling).
//
// Node-side only. Mirrors python/rrcp/enqueue.py: requests a
// remote-execution command on a peer (e.g. an RSS gateway) or triggers
// folder-sync work; the local `rrcpd` drains the spool over its links.
// The envelope carries a Dacar cap minted for this node: sync verbs need
// the share relation, other commands an `execute` grant on
// `rrcp:cmd:<cmd>`.

import { randomUUID } from "node:crypto";
import process from "node:process";

import {
  authorizationTarget,
  ownerHashFromPublicKey,
  ProvisionedCaps,
  parseCaps,
  ShareAuthority,
} from "../auth.js";
import { Envelope } from "../envelope.js";
import { Spool } from "../spool.js";
import {
  bytesToHex,
  CliError,
  hexToBytes,
  isHex,
  parseArgs,
  withDefaults,
} from "./args.js";
import { loadIdentityFile } from "./identity.js";

const DEFAULT_TTL = 604800;

/**
 * @param {string[]} [argv]
 * @returns {Promise<number>}
 */
export async function main(argv = process.argv.slice(2)) {
  let parsed;
  try {
    parsed = parseArgs(argv, {
      spool: { type: "string" },
      identity: { type: "string" },
      "owner-key": { type: "string" },
      "owner-public-key": { type: "string" },
      cap: { type: "string", repeat: true },
      salt: { type: "string" },
      peer: { type: "string" },
      cmd: { type: "string" },
      arg: { type: "string", repeat: true },
      share: { type: "string" },
      grade: { type: "string" },
      ttl: { type: "number" },
      "policy-token": { type: "string", repeat: true },
      "paper-file": { type: "string" },
      "peer-public-key": { type: "string" },
    });
    const options = withDefaults(parsed.values, {
      grade: "A",
      ttl: DEFAULT_TTL,
    });
    const capList = parsed.collect.cap ?? [];
    const argList = parsed.collect.arg ?? [];
    validate(options, capList, argList, parsed.collect["policy-token"] ?? []);
    await enqueue(
      options,
      capList,
      argList,
      parsed.collect["policy-token"] ?? [],
    );
    return 0;
  } catch (error) {
    process.stderr.write(`rrcp: ${error.message}\n`);
    return 2;
  }
}

/**
 * @param {Record<string, string|number|boolean>} options
 * @param {string[]} capList
 * @param {string[]} argList
 * @param {string[]} tokenList Dacar operation tokens for a `cmd=lxm` payload
 */
function validate(options, capList, argList, tokenList = []) {
  if (!options.spool) throw new CliError("--spool is required");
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
  const peer = options.peer;
  if (!peer) throw new CliError("--peer is required");
  if (!isHex(String(peer))) throw new CliError("--peer must be hex");
  if (String(peer).length !== 32) {
    throw new CliError(
      "--peer must be a 32-hex-char transport destination hash",
    );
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
  parseCaps(capList);
  const grade = String(options.grade);
  if (grade.length !== 1) {
    throw new CliError("--grade must be a single priority-grade character");
  }
  const cmd = options.cmd;
  if (!cmd) throw new CliError("--cmd is required");
  if (String(cmd).startsWith("sync-") && !options.share) {
    throw new CliError("--share is required for sync-* commands");
  }
  if (String(cmd) === "lxm") {
    if (!options["paper-file"] && !(tokenList ?? []).length) {
      throw new CliError(
        "cmd=lxm requires --paper-file or --policy-token (with --peer-public-key)",
      );
    }
    if (options["paper-file"] && (tokenList ?? []).length) {
      throw new CliError(
        "choose either --paper-file or --policy-token, not both",
      );
    }
    if ((tokenList ?? []).length && !options["peer-public-key"]) {
      throw new CliError(
        "--policy-token needs --peer-public-key to seal the paper message",
      );
    }
    const peerKey = options["peer-public-key"];
    if (peerKey) {
      if (!isHex(String(peerKey)))
        throw new CliError("--peer-public-key must be hex");
      if (String(peerKey).length !== 128) {
        throw new CliError(
          "--peer-public-key must be a 64-byte RNS public key (128 hex chars)",
        );
      }
    }
  }
}

/**
 * @param {Record<string, string|number|boolean>} options
 * @param {string[]} capList
 * @param {string[]} argList
 * @param {string[]} tokenList Dacar operation tokens for a `cmd=lxm` payload
 */
async function enqueue(options, capList, argList, tokenList = []) {
  const { unlabeled, labeled } = parseCaps(capList);
  /** @type {Record<string, string>} */
  const jobArgs = {};
  for (const token of argList) {
    const eq = token.indexOf("=");
    const key = token.slice(0, eq);
    const value = token.slice(eq + 1);
    if (eq <= 0 || !key || key in jobArgs) {
      throw new CliError(`malformed --arg: ${token}`);
    }
    jobArgs[key] = value;
  }
  if (options.share) jobArgs.share ??= String(options.share);

  const identity = await loadIdentityFile(String(options.identity));
  if (identity === null) {
    throw new CliError(`cannot load RNS identity file: ${options.identity}`);
  }
  const salt = hexToBytes(String(options.salt));
  const share = jobArgs.share;
  /** @type {ShareAuthority|ProvisionedCaps} */
  let authority;
  const ownerKey = options["owner-key"];
  if (ownerKey) {
    const ownerIdentity = await loadIdentityFile(String(ownerKey));
    if (ownerIdentity === null) {
      throw new CliError(`cannot load owner RNS identity file: ${ownerKey}`);
    }
    authority = new ShareAuthority(share ?? "default", ownerIdentity, salt);
  } else {
    const ownerPublicKey = hexToBytes(String(options["owner-public-key"]));
    const ownerHash = await ownerHashFromPublicKey(ownerPublicKey);
    // a single job: unlabeled provisions suffice for execute caps;
    // share-labeled ones apply when the job names a share (labeled wins)
    const caps = share ? { ...(labeled[share] ?? {}) } : {};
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

  const cmd = String(options.cmd);
  const target = authorizationTarget(cmd, jobArgs);
  if (target === null) {
    throw new CliError(`${cmd} is an internal record, not a user command`);
  }
  const [objectId, relation] = target;
  const cap = await authority.mintGrant(
    objectId,
    relation,
    identity.identityHash,
  );

  const payload =
    cmd === "lxm"
      ? await buildLxmPayload(options, identity, tokenList)
      : undefined;

  const spool = new Spool(String(options.spool));
  const envelope = new Envelope(
    {
      v: "1",
      id: randomUUID().replace(/-/g, "").slice(0, 8),
      grade: String(options.grade),
      src: bytesToHex(identity.identityHash),
      dst: String(options.peer),
      created: String(Math.trunc(Date.now() / 1000)),
      ttl: String(options.ttl),
      cmd,
      args: Object.entries(jobArgs)
        .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
        .map(([key, value]) => `${key}=${value}`)
        .join(" "),
      cap,
    },
    payload,
  );
  await spool.enqueue(envelope);
  process.stdout.write(`queued ${envelope.filename}\n`);
}

/**
 * Build the sealed-paper payload for a `cmd=lxm` job (SPEC.md §9): a
 * pre-sealed packet file, or the `--policy-token` list sealed here into
 * a paper message addressed to the peer's `lxmf.delivery` destination
 * (needs `--peer-public-key`, so sealing works offline).
 *
 * @param {Record<string, string|number|boolean>} options
 * @param {any} identity the local RNS identity (paper sender)
 * @param {string[]} tokenList
 * @returns {Promise<Uint8Array>}
 */
async function buildLxmPayload(options, identity, tokenList) {
  if (options["paper-file"]) {
    const fs = await import("node:fs/promises");
    return new Uint8Array(await fs.readFile(String(options["paper-file"])));
  }
  const { Identity } = await import("@reticulum/core");
  const { sealPolicyPayload } = await import("../commands/lxm.js");
  const recipient = await Identity.fromPublicKey(
    hexToBytes(String(options["peer-public-key"])),
  );
  return await sealPolicyPayload(recipient, identity, tokenList, {
    timestamp: Math.trunc(Date.now() / 1000),
  });
}
