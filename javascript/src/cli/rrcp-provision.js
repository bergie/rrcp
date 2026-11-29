// `rrcp-provision` — bootstrap RRCP-specific provisioning material.
//
// Node-side only. Mirrors python/rrcp/provision.py: only the pieces
// RRCP itself owns live here; the Dacar authorization plane is managed
// by the `dacar` CLI it ships with.
//
// * node identities — `rrcp-provision identity`
// * the share owner identity — `rrcp-provision owner` (an RNS identity,
//   the same format the dacar CLI manages)
// * namespace salt — `dacar init --salt` / `dacar salt new`
// * grant minting, policy distribution, evaluation — `dacar grant`,
//   `dacar apply`, `dacar check`
//
// Both subcommands are idempotent — an existing file is loaded and its
// hashes re-printed rather than regenerated, so re-running a
// provisioning script never rotates keys by accident.

import process from "node:process";
import { existsSync } from "node:fs";
import { CliError, bytesToHex } from "./args.js";
import { loadIdentityFile, saveIdentityFile } from "./identity.js";
import { transportDestinationHash } from "../transport.js";

/**
 * @param {string} file
 * @param {string} what
 * @returns {Promise<{ identity: any, created: boolean }>}
 */
async function loadOrCreateIdentity(file, what) {
  if (existsSync(file)) {
    const identity = await loadIdentityFile(file);
    if (identity === null) {
      throw new CliError(`not a loadable RNS identity with a signing key: ${file}`);
    }
    return { identity, created: false };
  }
  const identity = await import("@reticulum/core").then((m) => m.Identity.generate());
  await saveIdentityFile(identity, file);
  process.stderr.write(`created ${what} identity file ${file}\n`);
  return { identity, created: true };
}

/**
 * Create the node identity when missing; print both useful hashes.
 *
 * @param {string} file
 * @returns {Promise<any>} the identity
 */
export async function provisionIdentity(file) {
  const { identity } = await loadOrCreateIdentity(file, "node");
  const destination = transportDestinationHash(identity.identityHash);
  process.stdout.write(`identity: ${bytesToHex(identity.identityHash)}\n`);
  process.stdout.write(
    `destination: ${bytesToHex(destination)}  # use as --peer on remote nodes\n`,
  );
  return identity;
}

/**
 * Create the owner identity when missing; print the trust-anchor hash.
 *
 * @param {string} file
 * @returns {Promise<any>} the identity
 */
export async function provisionOwner(file) {
  const { identity } = await loadOrCreateIdentity(file, "owner");
  process.stdout.write(`owner: ${bytesToHex(identity.identityHash)}  # Dacar trust anchor / issuer hash\n`);
  process.stdout.write(
    "grants: mint with the dacar CLI, e.g. dacar grant <peer-hash> write rrcp:sync:<share> --no-apply -o grant.hex\n",
  );
  return identity;
}

/**
 * @param {string[]} [argv]
 * @returns {Promise<number>}
 */
export async function main(argv = process.argv.slice(2)) {
  const [command, file] = argv;
  const usage = `usage: rrcp-provision {identity|owner} [FILE]`;
  try {
    if (command === "identity") {
      await provisionIdentity(file ?? "identity");
    } else if (command === "owner") {
      await provisionOwner(file ?? "owner.identity");
    } else {
      throw new CliError(`${usage}\nunknown or missing subcommand: ${command ?? ""}`);
    }
    return 0;
  } catch (error) {
    process.stderr.write(
      error instanceof CliError ? `${error.message}\n` : `rrcp-provision: ${error.message}\n`,
    );
    return 2;
  }
}
