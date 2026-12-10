// Multi-share daemon configuration — `[share:NAME]` and `[caps]` INI sections.
//
// Node-side only. Mirrors python/rrcp/cli.py `parse_share_config`: each
// `[share:NAME]` section declares one synced share (required `root`;
// optional per-share `peer`, `max_file_bytes`, `ignore`, `caps`), so
// several folder hierarchies sync over a single RNS identity,
// destination, and spool instead of one process per share. A `[caps]`
// section carries default provisioned tokens (relation → token) for
// every mounted share; a per-share `caps` option (`relation=TOKEN`
// entries) overrides the global defaults for the relations it names.

import { RELATION_EXECUTE, RELATION_READ, RELATION_WRITE } from "../auth.js";

/** Share names are slugs — they are Dacar object labels (`rrcp:sync:<share>`). */
const SHARE_NAME_RE = /^[0-9A-Za-z][0-9A-Za-z_-]*$/;

/** Relations a provisioned cap may name — the `--cap` flag's set. */
const CAP_RELATIONS = [RELATION_READ, RELATION_WRITE, RELATION_EXECUTE];

/**
 * @param {string} path
 * @returns {Promise<{shares: Record<string, Record<string, string|Record<string, string>>>, globalCaps: Record<string, string>}>}
 */
export async function parseShareConfig(path) {
  const { readFile } = await import("node:fs/promises");
  const text = await readFile(path, "utf-8");
  return parseShareConfigText(text, path);
}

/**
 * @param {string} text
 * @param {string} source
 * @returns {{shares: Record<string, Record<string, string|Record<string, string>>>, globalCaps: Record<string, string>}}
 */
export function parseShareConfigText(text, source) {
  /** @type {Record<string, Record<string, string|Record<string, string>>>} */
  const shares = {};
  /** @type {Record<string, string>} */
  const globalCaps = {};
  let section = null; // "caps" or a share name
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#") || line.startsWith(";")) continue;
    const shareHeader = /^\[share:([^\]]+)\]$/.exec(line);
    if (shareHeader) {
      const name = shareHeader[1];
      if (!SHARE_NAME_RE.test(name)) {
        throw new Error(`invalid share name in ${source}: ${JSON.stringify(name)}`);
      }
      if (name in shares) {
        throw new Error(`duplicate [share:${name}] section in ${source}`);
      }
      section = name;
      shares[name] = {};
      continue;
    }
    if (line === "[caps]") {
      section = "caps";
      continue;
    }
    if (line.startsWith("[")) {
      throw new Error(`unsupported section in ${source}: ${line}`);
    }
    if (section === null) {
      throw new Error(
        `option outside a [share:NAME] or [caps] section in ${source}: ${line}`,
      );
    }
    const eq = line.indexOf("=");
    if (eq <= 0) {
      throw new Error(`malformed option in ${source}: ${line}`);
    }
    const key = line.slice(0, eq).trim();
    const value = line.slice(eq + 1).trim();
    if (section === "caps") {
      if (!CAP_RELATIONS.includes(key)) {
        throw new Error(`[caps] unknown relation in ${source}: ${key}`);
      }
      if (!value) {
        throw new Error(`[caps] ${key} is empty in ${source}`);
      }
      globalCaps[key] = value;
      continue;
    }
    shares[section][key] = value;
  }
  for (const [name, options] of Object.entries(shares)) {
    if (!options.root) {
      throw new Error(`[share:${name}] has no root option`);
    }
    if (options.peer && options.peer.length !== 32) {
      throw new Error(
        `[share:${name}] peer must be a 32-hex-char transport destination hash`,
      );
    }
    if (
      options.max_file_bytes !== undefined &&
      !/^\d+$/.test(options.max_file_bytes)
    ) {
      throw new Error(`[share:${name}] max_file_bytes must be an integer`);
    }
    if (options.caps !== undefined) {
      /** @type {Record<string, string>} */
      const caps = {};
      for (const entry of String(options.caps).split(/\s+/).filter(Boolean)) {
        const eqAt = entry.indexOf("=");
        const relation = eqAt > 0 ? entry.slice(0, eqAt) : "";
        const token = eqAt > 0 ? entry.slice(eqAt + 1) : "";
        if (!relation || !token) {
          throw new Error(
            `[share:${name}] caps entries must be relation=TOKEN in ${source}`,
          );
        }
        if (!CAP_RELATIONS.includes(relation)) {
          throw new Error(
            `[share:${name}] caps has unknown relation in ${source}: ${relation}`,
          );
        }
        if (relation in caps) {
          throw new Error(
            `[share:${name}] caps repeats relation in ${source}: ${relation}`,
          );
        }
        caps[relation] = token;
      }
      options.caps = caps;
    } else {
      options.caps = {};
    }
  }
  if (Object.keys(shares).length === 0) {
    throw new Error(`no [share:NAME] sections in ${source}`);
  }
  return { shares, globalCaps };
}
