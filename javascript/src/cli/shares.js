// Multi-share daemon configuration — `[share:NAME]` INI sections.
//
// Node-side only. Mirrors python/rrcp/cli.py `parse_share_config`: each
// `[share:NAME]` section declares one synced share (required `root`;
// optional per-share `peer`, `max_file_bytes`, `ignore`), so several
// folder hierarchies sync over a single RNS identity, destination, and
// spool instead of one process per share.

/** Share names are slugs — they are Dacar object labels (`rrcp:sync:<share>`). */
const SHARE_NAME_RE = /^[0-9A-Za-z][0-9A-Za-z_-]*$/;

/**
 * @param {string} path
 * @returns {Promise<Record<string, Record<string, string>>>} share name → options
 */
export async function parseShareConfig(path) {
  const { readFile } = await import("node:fs/promises");
  const text = await readFile(path, "utf-8");
  return parseShareConfigText(text, path);
}

/**
 * @param {string} text
 * @param {string} source
 * @returns {Record<string, Record<string, string>>}
 */
export function parseShareConfigText(text, source) {
  /** @type {Record<string, Record<string, string>>} */
  const shares = {};
  let section = null;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#") || line.startsWith(";")) continue;
    const header = /^\[share:([^\]]+)\]$/.exec(line);
    if (header) {
      const name = header[1];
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
    if (line.startsWith("[")) {
      throw new Error(`unsupported section in ${source}: ${line}`);
    }
    if (section === null) {
      throw new Error(`option outside a [share:NAME] section in ${source}: ${line}`);
    }
    const eq = line.indexOf("=");
    if (eq <= 0) {
      throw new Error(`malformed option in ${source}: ${line}`);
    }
    const key = line.slice(0, eq).trim();
    const value = line.slice(eq + 1).trim();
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
  }
  if (Object.keys(shares).length === 0) {
    throw new Error(`no [share:NAME] sections in ${source}`);
  }
  return shares;
}
