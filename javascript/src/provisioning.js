// Out-of-band provisioning pair — SPEC.md §9.4.
//
// A receiver with no policy state fails closed: every `cap` verification
// and every Delta ingest is rejected until the store holds at least one
// trust anchor. The initial anchor set — and the spool's namespace salt
// where the deployment uses one — is therefore a local provisioning act:
// written to the spool's `state/` by a provisioning tool, or carried on
// the sneakernet mount itself, never received as unsealed network traffic.
//
// The pair lives in the spool's state directory:
//
// - `<spoolRoot>/state/anchors` — trusted owner identity hashes, one
//   32-hex value per line; empty lines are skipped. An **absent** file
//   anchors the local identity alone (a fresh node is its own trust
//   anchor, matching the dacar CLI's fresh-store convention); an
//   **empty** file anchors nobody and the policy fails closed.
// - `<spoolRoot>/state/cap-salt` — the 32-byte namespace salt as 64 hex
//   characters.
//
// Resolution order everywhere: the state files are the spool's durable
// provisioned state and win over CLI arguments; the CLI arguments are
// the fallback for nodes provisioned purely from the command line.
//
// Canonical implementation: python/rrcp/provisioning.py.

import { SALT_SIZE } from "@reticulum/dacar";
import { SharePolicy } from "./auth.js";
import { joinPath } from "./paths.js";

export const ANCHORS_FILE = "anchors";
export const SALT_FILE = "cap-salt";

const HASH_LINE_RE = /^[0-9a-f]{32}$/;
const SALT_RE = /^[0-9a-f]{64}$/;

/**
 * Malformed provisioning content — §9.4 is a local provisioning act, so
 * a malformed file is an operator error, never network input.
 */
export class ProvisioningError extends Error {}

/** @param {string} spoolRoot @returns {string} */
export function anchorsPath(spoolRoot) {
  return joinPath(spoolRoot, "state", ANCHORS_FILE);
}

/** @param {string} spoolRoot @returns {string} */
export function saltPath(spoolRoot) {
  return joinPath(spoolRoot, "state", SALT_FILE);
}

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToHex(data) {
  return Array.from(data)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * The provisioned anchor hashes, or `null` when the anchors file is
 * absent (the caller falls back to the local identity). An empty file
 * yields `[]` — the fail-closed state. Malformed lines throw
 * `ProvisioningError`.
 *
 * @param {import('./fs/node.js').FS} fs
 * @param {string} spoolRoot
 * @returns {Promise<Uint8Array[] | null>}
 */
export async function loadAnchors(fs, spoolRoot) {
  const path = anchorsPath(spoolRoot);
  let raw;
  try {
    raw = await fs.readFile(path);
  } catch {
    return null;
  }
  const anchors = [];
  for (const line of new TextDecoder().decode(raw).split("\n")) {
    const token = line.trim();
    if (!token) continue;
    if (!HASH_LINE_RE.test(token)) {
      throw new ProvisioningError(`malformed anchor line in ${path}: '${token}'`);
    }
    anchors.push(hexToBytes(token));
  }
  return anchors;
}

/**
 * The provisioned namespace salt, or `null` when the cap-salt file is
 * absent. Malformed content throws `ProvisioningError`.
 *
 * @param {import('./fs/node.js').FS} fs
 * @param {string} spoolRoot
 * @returns {Promise<Uint8Array | null>}
 */
export async function loadSalt(fs, spoolRoot) {
  const path = saltPath(spoolRoot);
  let raw;
  try {
    raw = await fs.readFile(path);
  } catch {
    return null;
  }
  const token = new TextDecoder().decode(raw).trim();
  if (!SALT_RE.test(token)) {
    throw new ProvisioningError(`malformed salt in ${path}`);
  }
  return hexToBytes(token);
}

/**
 * Provision the anchors file (one 32-hex hash per line; an empty array
 * writes the fail-closed empty file).
 *
 * @param {import('./fs/node.js').FS} fs
 * @param {string} spoolRoot
 * @param {Uint8Array[]} hashes
 */
export async function writeAnchors(fs, spoolRoot, hashes) {
  const out = hashes.map(bytesToHex).join("\n") + (hashes.length ? "\n" : "");
  await fs.mkdir(joinPath(spoolRoot, "state"), { recursive: true });
  await fs.writeFile(anchorsPath(spoolRoot), new TextEncoder().encode(out));
}

/**
 * Provision the cap-salt file (64 hex characters).
 *
 * @param {import('./fs/node.js').FS} fs
 * @param {string} spoolRoot
 * @param {Uint8Array} salt
 */
export async function writeSalt(fs, spoolRoot, salt) {
  if (salt.length !== SALT_SIZE) {
    throw new ProvisioningError(`a namespace salt is ${SALT_SIZE} bytes, got ${salt.length}`);
  }
  await fs.mkdir(joinPath(spoolRoot, "state"), { recursive: true });
  await fs.writeFile(saltPath(spoolRoot), new TextEncoder().encode(bytesToHex(salt) + "\n"));
}

/**
 * Build the receiver-side SharePolicy from the provisioning pair,
 * falling back to the node's own identity when the anchors file is
 * absent (§9.4).
 *
 * @param {import('./fs/node.js').FS} fs
 * @param {string} spoolRoot
 * @param {{ ownerHash?: Uint8Array, salt?: Uint8Array, ownerPublicKey?: Uint8Array | Uint8Array[] | Map<Uint8Array,Uint8Array>, identityHash?: Uint8Array }} [fallbacks]
 * @returns {Promise<SharePolicy>}
 */
export async function policyFromSpool(fs, spoolRoot, fallbacks = {}) {
  const fileAnchors = await loadAnchors(fs, spoolRoot);
  const fileSalt = await loadSalt(fs, spoolRoot);
  const salt = fileSalt ?? fallbacks.salt;
  let anchors;
  if (fileAnchors !== null) {
    anchors = fileAnchors;
  } else if (fallbacks.ownerHash) {
    anchors = [fallbacks.ownerHash];
  } else if (fallbacks.identityHash) {
    anchors = [fallbacks.identityHash];
  } else {
    anchors = [];
  }
  return new SharePolicy(anchors, salt, fallbacks.ownerPublicKey);
}
