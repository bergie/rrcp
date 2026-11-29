// RNS identity file handling for the RRCP command-line utilities.
//
// Node-side only (the library stays browser-portable): loads and saves
// RNS identity files in the canonical 64-byte format Python Reticulum
// tooling writes (`X25519_priv(32) || Ed25519_priv(32)`), so identities
// created by `rrcp-provision identity` / `dacar identity` are
// interchangeable across implementations and runtimes.

import { readFile, writeFile } from "node:fs/promises";
import { Identity } from "@reticulum/core";

/**
 * Load an RNS identity from an identity file, or return null when the
 * file holds no usable signing key.
 *
 * @param {string} path
 * @returns {Promise<Identity|null>}
 */
export async function loadIdentityFile(path) {
  let data;
  try {
    data = await readFile(path);
  } catch {
    return null;
  }
  const identity = await Identity.fromBytes(new Uint8Array(data));
  if (identity === null) return null;
  // a public-only identity cannot mint grants; the daemon and CLI tools
  // need the signing half
  let hasSigningKey = false;
  try {
    await identity.getPrivateKey();
    hasSigningKey = true;
  } catch {
    hasSigningKey = false;
  }
  return hasSigningKey ? identity : null;
}

/**
 * Save an identity in the canonical 64-byte private-key format.
 *
 * @param {Identity} identity
 * @param {string} path
 * @returns {Promise<void>}
 */
export async function saveIdentityFile(identity, path) {
  await writeFile(path, await identity.getPrivateKey());
}

/** @param {Uint8Array} bytes @returns {string} */
export function bytesToHex(bytes) {
  let hex = "";
  for (const byte of bytes) hex += byte.toString(16).padStart(2, "0");
  return hex;
}
