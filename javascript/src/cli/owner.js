// Owner credential resolution shared by the RRCP daemon CLIs.
//
// Node-side only. Either `--owner-key` (a full RNS identity file — this
// node mints its own grants) or `--owner-public-key` (a peer that holds
// only provisioned grant tokens). Mirrors the resolution in
// python/rrcp/cli.py `build_authorities`.

import { ownerHashFromPublicKey } from "../auth.js";
import { CliError, hexToBytes } from "./args.js";
import { loadIdentityFile } from "./identity.js";

/**
 * @param {Record<string, string|number|boolean>} options
 * @returns {Promise<{ ownerHash: Uint8Array, ownerPublicKey: Uint8Array, ownerIdentity: any|null }>}
 */
export async function resolveOwner(options) {
  const ownerKey = options["owner-key"];
  if (ownerKey) {
    const ownerIdentity = await loadIdentityFile(String(ownerKey));
    if (ownerIdentity === null) {
      throw new CliError(`cannot load owner RNS identity file: ${ownerKey}`);
    }
    return {
      ownerHash: ownerIdentity.identityHash,
      ownerPublicKey: await ownerIdentity.getPublicKey(),
      ownerIdentity,
    };
  }
  const ownerPublicKey = hexToBytes(String(options["owner-public-key"]));
  return {
    ownerHash: await ownerHashFromPublicKey(ownerPublicKey),
    ownerPublicKey,
    ownerIdentity: null,
  };
}
