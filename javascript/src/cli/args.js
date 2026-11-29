// Shared plumbing for the RRCP command-line utilities.
//
// Node-side only; uses `node:` built-ins exclusively, so the same
// modules run under Node.js, Bun, and Deno. Argument parsing mirrors the
// canonical Python CLIs (argparse) — flag names, defaults, and error
// messages stay compatible so provisioning docs apply to both.

import process from "node:process";
import { parseCaps } from "../auth.js";

/**
 * @typedef {Object} ParsedArgs
 * @property {Record<string, string|boolean|number>} values
 * @property {Record<string, string[]>} collect repeated flags
 * @property {string[]} positionals
 * @property {string[]} rest unrecognized flags (an error in strict use)
 */

/**
 * @param {string[]} argv
 * @param {Record<string, { type?: "string"|"number"|"boolean", repeat?: boolean, default?: string|number|boolean }>} spec
 *        flag name (long form, no leading dashes) → spec; boolean flags
 *        default to false, string flags may take `--flag=value` or
 *        `--flag value`
 * @returns {ParsedArgs}
 */
export function parseArgs(argv, spec) {
  /** @type {Record<string, string|boolean|number>} */
  const values = {};
  /** @type {Record<string, string[]>} */
  const collected = {};
  /** @type {string[]} */
  const positionals = [];
  /** @type {string[]} */
  const rest = [];
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (!token.startsWith("--")) {
      positionals.push(token);
      continue;
    }
    let name = token.slice(2);
    let inline;
    const eq = name.indexOf("=");
    if (eq !== -1) {
      inline = name.slice(eq + 1);
      name = name.slice(0, eq);
    }
    const option = spec[name];
    if (!option) {
      rest.push(token);
      continue;
    }
    const type = option.type ?? "string";
    if (type === "boolean") {
      values[name] = true;
      continue;
    }
    let value = inline;
    if (value === undefined) {
      if (i + 1 >= argv.length) {
        throw new CliError(`argument --${name}: expected a value`);
      }
      value = argv[++i];
    }
    if (type === "number") {
      const parsed = Number(value);
      if (!Number.isInteger(parsed)) {
        throw new CliError(`argument --${name}: not a number: ${value}`);
      }
      value = parsed;
    }
    if (option.repeat) {
      (collected[name] ?? (collected[name] = [])).push(String(value));
    } else if (name in values) {
      throw new CliError(`argument --${name}: given more than once`);
    } else {
      values[name] = value;
    }
  }
  return { values, collect: collected, positionals, rest };
}

/**
 * @param {Record<string, string|boolean|number>} values
 * @param {Record<string, string|number|boolean>} defaults
 * @returns {Record<string, string|boolean|number>}
 */
export function withDefaults(values, defaults) {
  const merged = { ...values };
  for (const [name, value] of Object.entries(defaults)) {
    if (merged[name] === undefined) merged[name] = value;
  }
  return merged;
}

/** CLI usage error — exits 2, like argparse. */
export class CliError extends Error {
  /** @param {string} message */
  constructor(message) {
    super(message);
    this.name = "CliError";
  }
}

/** @param {string} value @returns {boolean} */
export function isHex(value) {
  return /^[0-9a-fA-F]*$/.test(value);
}

/** @param {string} value @returns {Uint8Array} */
export function hexToBytes(value) {
  const bytes = new Uint8Array(value.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(value.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

/** @param {Uint8Array} bytes @returns {string} */
export function bytesToHex(bytes) {
  let hex = "";
  for (const byte of bytes) hex += byte.toString(16).padStart(2, "0");
  return hex;
}

/**
 * Mutually exclusive required options — the `--owner-key` /
 * `--owner-public-key` pair everywhere (argparse's
 * mutually-exclusive-group semantics).
 *
 * @param {Record<string, string|boolean|number>} values
 * @param {string[]} names
 */
export function requireExclusive(values, names) {
  const given = names.filter((name) => values[name] !== undefined);
  if (given.length === 0) {
    throw new CliError(`one of --${names.join(", --")} is required`);
  }
  if (given.length > 1) {
    throw new CliError(`--${given.join(" and --")} are mutually exclusive`);
  }
}

/** Validate the shared owner/salt/peer/caps option set. */
export function validateCommonOptions(options) {
  if (!options.spool) throw new CliError("--spool is required");
  if (!options.salt) throw new CliError("--salt is required");
  if (!isHex(options.salt)) throw new CliError("--salt must be hex");
  if (options.peer !== undefined) {
    if (!isHex(options.peer)) throw new CliError("--peer must be hex");
    if (options.peer.length !== 32) {
      throw new CliError("--peer must be a 32-hex-char transport destination hash");
    }
  }
  if (options.ownerPublicKey !== undefined) {
    if (!isHex(options.ownerPublicKey)) throw new CliError("--owner-public-key must be hex");
    if (options.ownerPublicKey.length !== 128) {
      throw new CliError(
        "--owner-public-key must be a 64-byte RNS public key (128 hex chars)",
      );
    }
  }
  parseCaps(options.cap ?? []);
}

/**
 * @param {string} message
 * @returns {never}
 */
export function exitError(message) {
  process.stderr.write(`${message}\n`);
  process.exit(2);
}
