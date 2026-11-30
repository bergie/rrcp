// `rss-fetch` — have an internet-connected gateway node fetch feeds.
//
// Canonical implementation: python/rrcp/commands/rss.py. The gateway
// answers a `rss-fetch` job with a `sync-delta` reply whose payload
// carries the new entries as Markdown notes, addressed to the requesting
// node. The requester's ordinary `sync-delta` handler writes them into
// its share, where the regular folder-sync machinery versions and
// propagates them — fetching and syncing reuse one pipeline.
//
// Job args (space-separated `key=value`, per §3.1):
//
// * `url` — the feed URL (required; URLs carry no raw spaces)
// * `max_items` — cap on entries per fetch (default 20)
// * `feed` — directory name under `rss/` (default: derived from the URL host)
//
// Note layout: `rss/<feed>/<yyyymmdd>-<slug>-<guidhash8>.md` — the GUID
// hash makes paths content-stable, so an entry is fetched once and
// repeated fetches deduplicate through the gateway's per-URL seen-state
// (persisted under the spool `state/` directory).
//
// Parsing is dependency-free: a small strict XML tokenizer covers RSS
// 2.0 and Atom. The fetch function is injectable for tests; production
// uses the runtime `fetch` (Node 18+, Bun, Deno). Descriptions are
// crudely tag-stripped into plain text — good enough for reading notes,
// not a HTML rendering engine.

import { readFile, rename, writeFile } from "node:fs/promises";
import { createHash } from "node:crypto";

import { RELATION_WRITE } from "../auth.js";
import { Envelope } from "../envelope.js";
import { DeltaWriter } from "../sync/delta.js";

/** @param {string} hex @returns {Uint8Array} */
function hexToBytes(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

export const DEFAULT_MAX_ITEMS = 20;
export const FETCH_TIMEOUT_SECONDS = 20;
export const USER_AGENT = "rrcp-gateway/0.1 (+https://github.com/bergie/rrcp)";
export const SEEN_STATE_LIMIT = 500;

/**
 * Only web feeds are fetched. The gateway is internet-facing and the
 * `url` arg is chosen by the requester, so `file://` (local file read),
 * `ftp://`, and everything else is refused; redirects that leave
 * HTTP(S) are refused too.
 */
const ALLOWED_SCHEMES = new Set(["http", "https"]);

/** Malformed or unparsable feeds. */
export class FetchError extends Error {}

/** @param {string} url */
function urlScheme(url) {
  const scheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.exec(url)?.[0];
  return (scheme ?? "").slice(0, -1).toLowerCase();
}

/** @throws {FetchError} unless `url` is a plain HTTP(S) URL. */
export function checkUrlScheme(url) {
  const scheme = urlScheme(url);
  if (!ALLOWED_SCHEMES.has(scheme)) {
    throw new FetchError(`unsupported URL scheme: ${scheme || "(none)"}`);
  }
}

/** @param {string} tag @returns {string} local name of an XML tag */
function localName(tag) {
  return tag.replace(/^\{[^}]*\}/, "");
}

/** @param {XmlLike|null} element @returns {string} */
function textOf(element) {
  return element === null ? "" : element.text.trim();
}

/** @param {XmlLike} element @returns {string} */
function entryLink(element) {
  for (const child of element.children) {
    const name = localName(child.name);
    if (name === "link") {
      const href = child.attrs.get("href");
      if (href) return href.trim();
      if (child.text.trim()) return child.text.trim();
    }
  }
  return "";
}

/** @param {XmlLike} element @returns {string} */
function entryId(element) {
  for (const child of element.children) {
    if (["guid", "id"].includes(localName(child.name))) {
      const value = textOf(child);
      if (value) return value;
    }
  }
  // fall back to the link, then the title — anything stable per entry
  return (
    entryLink(element) ||
    textOf(element.children.find((child) => localName(child.name) === "title") ?? null)
  );
}

/** @param {XmlLike} element @returns {string} */
function entrySummary(element) {
  for (const child of element.children) {
    if (["description", "summary", "content"].includes(localName(child.name))) {
      const value = textOf(child);
      if (value) return value;
    }
  }
  return "";
}

/** @param {XmlLike} element @param {number} fetchedAt @returns {string} */
function entryDate(element, fetchedAt) {
  for (const child of element.children) {
    if (["pubDate", "published", "updated", "date"].includes(localName(child.name))) {
      const raw = textOf(child);
      if (raw) return normalizeDate(raw);
    }
  }
  return new Date(fetchedAt * 1000).toISOString().slice(0, 10);
}

/** RFC 2822 / ISO-8601 feed dates to `YYYY-MM-DD`; raw otherwise. */
function normalizeDate(raw) {
  const parsed = new Date(raw);
  if (!Number.isNaN(parsed.getTime())) {
    return parsed.toISOString().slice(0, 10);
  }
  if (/^\d{4}-\d{2}-\d{2}/.test(raw)) return raw.slice(0, 10);
  return raw;
}

/** Minimal XML node. */
class XmlLike {
  constructor(name) {
    this.name = name;
    this.attrs = new Map();
    this.children = [];
    this.text = "";
  }
}

/**
 * Parse RSS 2.0 or Atom XML into entry dicts (title, link, id, ...).
 *
 * @param {Uint8Array} data
 * @param {number} [fetchedAt] unix seconds
 */
export function parseFeed(data, fetchedAt = Date.now() / 1000) {
  // RSS/Atom feeds never need a DTD; refusing documents with one closes
  // the entity-expansion ("billion laughs") exposure on the
  // internet-facing gateway
  const text = new TextDecoder("utf-8", { fatal: false }).decode(data);
  if (text.toLowerCase().includes("<!doctype")) {
    throw new FetchError("feed DTDs are not accepted");
  }
  let root;
  try {
    root = parseXml(text);
  } catch (error) {
    throw new FetchError(`malformed feed XML: ${error.message}`);
  }
  /** @type {Record<string, string>[]} */
  const entries = [];
  const visit = (/** @type {XmlLike} */ node) => {
    const name = localName(node.name);
    if (name === "item" || name === "entry") {
      const titleChild = node.children.find((child) => localName(child.name) === "title");
      const title = textOf(titleChild ?? null);
      entries.push({
        title: title || "(untitled)",
        link: entryLink(node),
        guid: entryId(node) || title,
        summary: entrySummary(node),
        date: entryDate(node, fetchedAt),
      });
    }
    for (const child of node.children) visit(child);
  };
  visit(root);
  if (entries.length === 0) {
    throw new FetchError("feed contains no entries");
  }
  return entries;
}

/**
 * Parse a well-formed XML document into a node tree. Strict enough for
 * feeds: comments, declarations, DOCTYPE fragments, and processing
 * instructions are skipped; CDATA sections become text; entities are
 * decoded; unclosed tags throw.
 *
 * @param {string} input
 * @returns {XmlLike}
 */
function parseXml(input) {
  const root = new XmlLike("#document");
  const stack = [root];
  let i = 0;
  const lastText = () => stack[stack.length - 1];
  while (i < input.length) {
    const lt = input.indexOf("<", i);
    if (lt === -1) {
      lastText().text += decodeEntities(input.slice(i));
      break;
    }
    if (lt > i) lastText().text += decodeEntities(input.slice(i, lt));
    if (input.startsWith("<!--", lt)) {
      const end = input.indexOf("-->", lt + 4);
      if (end === -1) throw new Error("unterminated comment");
      i = end + 3;
      continue;
    }
    if (input.startsWith("<![CDATA[", lt)) {
      const end = input.indexOf("]]>", lt + 9);
      if (end === -1) throw new Error("unterminated CDATA");
      lastText().text += input.slice(lt + 9, end);
      i = end + 3;
      continue;
    }
    if (input.startsWith("<!", lt) || input.startsWith("<?", lt)) {
      // DOCTYPE, declaration, processing instruction — skipped wholesale
      // (feeds carrying a DOCTYPE were refused above)
      const end = input.indexOf(">", lt);
      if (end === -1) throw new Error("unterminated markup declaration");
      i = end + 1;
      continue;
    }
    if (input.startsWith("</", lt)) {
      const end = input.indexOf(">", lt);
      if (end === -1) throw new Error("unterminated end tag");
      const name = input.slice(lt + 2, end).trim();
      const top = stack[stack.length - 1];
      if (top.name !== name && top.name !== "#document") {
        throw new Error(`mismatched end tag: expected </${top.name}>, got </${name}>`);
      }
      if (stack.length > 1) stack.pop();
      i = end + 1;
      continue;
    }
    const gt = input.indexOf(">", lt);
    if (gt === -1) throw new Error("unterminated start tag");
    const tagBody = input.slice(lt + 1, gt);
    const selfClosing = tagBody.endsWith("/");
    const body = selfClosing ? tagBody.slice(0, -1) : tagBody;
    const name = /^[^\s/>]+/.exec(body)?.[0];
    if (!name) throw new Error("malformed tag name");
    const node = new XmlLike(name);
    const attrRe = /([^\s=]+)\s*=\s*("[^"]*"|'[^']*')/g;
    for (const match of body.matchAll(attrRe)) {
      node.attrs.set(match[1], decodeEntities(match[2].slice(1, -1)));
    }
    stack[stack.length - 1].children.push(node);
    if (!selfClosing) stack.push(node);
    i = gt + 1;
  }
  if (stack.length !== 1) {
    throw new Error(`unclosed element: ${stack[stack.length - 1].name}`);
  }
  return root;
}

const NAMED_ENTITIES = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: "\u00a0",
};

/** @param {string} text */
function decodeEntities(text) {
  return text.replace(/&(#x?[0-9a-fA-F]+|[a-zA-Z]+);/g, (_match, entity) => {
    if (entity.startsWith("#x") || entity.startsWith("#X")) {
      return String.fromCodePoint(parseInt(entity.slice(2), 16));
    }
    if (entity.startsWith("#")) {
      return String.fromCodePoint(parseInt(entity.slice(1), 10));
    }
    return NAMED_ENTITIES[entity.toLowerCase()] ?? `&${entity};`;
  });
}

/**
 * Fetch `url` over HTTP(S) and return the response body bytes. The
 * scheme is checked before any I/O and again on the final URL, so
 * `file://` requests and out-of-scheme redirects are both refused.
 *
 * @param {string} url
 * @param {number} [timeoutSeconds]
 * @returns {Promise<Uint8Array>}
 */
export async function defaultFetch(url, timeoutSeconds = FETCH_TIMEOUT_SECONDS) {
  checkUrlScheme(url);
  try {
    const response = await fetch(url, {
      headers: { "user-agent": USER_AGENT },
      signal: AbortSignal.timeout(timeoutSeconds * 1000),
    });
    checkUrlScheme(response.url);
    if (!response.ok) {
      throw new FetchError(`fetch failed for ${url}: HTTP ${response.status}`);
    }
    return new Uint8Array(await response.arrayBuffer());
  } catch (error) {
    if (error instanceof FetchError) throw error;
    throw new FetchError(`fetch failed for ${url}: ${error.message}`);
  }
}

/** @param {string} input @param {string} [fallback] @returns {string} */
export function slugify(input, fallback = "item") {
  let text = (input ?? "").replace(/<[^>]+>/g, "");
  text = decodeEntities(text).toLowerCase();
  text = text.replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
  return text.slice(0, 48) || fallback;
}

/** Crudely reduce an HTML description to plain text. */
export function stripHtml(text) {
  if (!text) return "";
  let stripped = text.replace(/<(script|style)[^>]*>[\s\S]*?<\/\1>/gi, " ");
  stripped = stripped.replace(/<[^>]+>/g, " ");
  return decodeEntities(stripped).replace(/\s+/g, " ").trim();
}

/** Render one entry as an Obsidian-friendly Markdown note. */
export function noteMarkdown(entry, feedUrl) {
  /** @type {string[]} */
  const lines = [`# ${stripHtml(entry.title) || "(untitled)"}`, ""];
  if (entry.link) lines.push(`- Link: ${entry.link}`);
  lines.push(`- Published: ${entry.date}`, `- Feed: ${feedUrl}`, "");
  const summary = stripHtml(entry.summary);
  if (summary) lines.push(summary, "");
  return new TextEncoder().encode(`${lines.join("\n")}`);
}

/**
 * @param {Record<string, string>} args
 * @param {string} url
 * @returns {string}
 */
export function feedDirName(args, url) {
  const name = args.feed || slugify(urlHostname(url), "feed");
  return slugify(name, "feed");
}

function urlHostname(url) {
  try {
    return new URL(url).hostname;
  } catch {
    return "feed";
  }
}

/** Per-URL seen-GUID state, persisted as JSON. */
class State {
  /** @param {string} path @param {{ readFile: typeof readFile }} [io] */
  constructor(path, io = { readFile }) {
    this.path = path;
    this.io = io;
    /** @type {{ seen: string[] }} */
    this.data = { seen: [] };
    this.loaded = false;
  }

  /** @returns {Promise<void>} */
  async load() {
    if (this.loaded) return;
    try {
      const text = await this.io.readFile(this.path);
      this.data = JSON.parse(new TextDecoder().decode(text));
    } catch {
      this.data = { seen: [] };
    }
    this.loaded = true;
  }

  /** @param {string} guid @returns {boolean} */
  seen(guid) {
    return this.data.seen.includes(guid);
  }

  /** @param {string} guid */
  mark(guid) {
    this.data.seen.push(guid);
    if (this.data.seen.length > SEEN_STATE_LIMIT) {
      this.data.seen = this.data.seen.slice(-SEEN_STATE_LIMIT);
    }
  }

  /** @returns {Promise<void>} */
  async save() {
    // concurrent rss-fetch jobs for the same URL share this State; a
    // shared `.tmp` staging path would race the rename (ENOENT), so
    // stage under a unique name and serialize saves per instance
    this._saving = (this._saving ?? Promise.resolve()).then(async () => {
      const staging = `${this.path}.${globalThis.crypto.randomUUID()}.tmp`;
      await this.io.writeFile(staging, new TextEncoder().encode(JSON.stringify(this.data)));
      await this.io.rename(staging, this.path);
    });
    await this._saving;
  }
}

/**
 * Build the `rss-fetch` handler wired to reply-job enqueueing.
 *
 * @param {Spool} spool
 * @param {ShareAuthority|ProvisionedCaps} authority
 * @param {Uint8Array} identityHash
 * @param {{
 *   nodeName: string,
 *   stateDir: string,
 *   fetch?: (url: string, timeout?: number) => Promise<Uint8Array>,
 *   now?: number|(() => number),
 *   io?: { readFile: typeof readFile, writeFile: typeof writeFile, rename: typeof rename },
 * }} options
 *        `nodeName` is the gateway's `--node` name (origin of the
 *        version vectors on generated notes); `stateDir` persists
 *        per-URL seen-GUID state (usually the spool `state/`
 *        directory); `fetch` is injectable for tests. The handler
 *        replies with a `sync-delta` write grant on the target share,
 *        minted the same way the daemon mints its own.
 * @returns {(envelope: any, args: Record<string, string>, context?: any) => Promise<void>}
 */
export function makeRssFetchHandler(spool, authority, identityHash, options) {
  const { nodeName, stateDir, io = { readFile, writeFile, rename } } = options;
  const fetch_ = options.fetch ?? defaultFetch;
  const now = options.now;

  function time() {
    if (now === undefined || now === null) return Math.trunc(Date.now() / 1000);
    if (typeof now === "function") return Math.trunc(now());
    return Math.trunc(now);
  }

  return async function rssFetch(envelope, args, context = {}) {
    const url = args.url;
    if (!url) throw new FetchError("missing url arg");
    checkUrlScheme(url);
    const maxItems = Number.parseInt(args.max_items ?? DEFAULT_MAX_ITEMS, 10);
    const feedDir = feedDirName(args, url);

    const urlHash = createHash("sha256").update(url).digest("hex").slice(0, 16);
    const state = new State(`${stateDir}/rss-${urlHash}.json`, io);
    await state.load();
    const fetchedAt = time();
    const parsed = parseFeed(await fetch_(url), fetchedAt);
    const entries = parsed
      .filter((entry) => !state.seen(entry.guid))
      .slice(0, Number.isNaN(maxItems) ? DEFAULT_MAX_ITEMS : maxItems);
    const writer = new DeltaWriter();
    const share = args.share ?? "notes";
    for (const entry of entries) {
      const guidHash = createHash("sha256").update(entry.guid, "utf8").digest("hex").slice(0, 8);
      const path = `rss/${feedDir}/${entry.date.replace(/-/g, "").slice(0, 8)}-${slugify(entry.title)}-${guidHash}.md`;
      writer.addFile(path, noteMarkdown(entry, url), { mtime: fetchedAt, ver: { [nodeName]: 1 } });
      state.mark(entry.guid);
    }
    if (entries.length > 0) {
      await state.save();
      const destination = context?.senderDestinationHash
        ? context.senderDestinationHash
        : hexToBytes(envelope.fields.src);
      await enqueueDeltaReply(spool, authority, identityHash, destination, share, writer.getvalue());
    }
  };
}

/**
 * @param {Spool} spool
 * @param {ShareAuthority|ProvisionedCaps} authority
 * @param {Uint8Array} identityHash
 * @param {Uint8Array} destination
 * @param {string} share
 * @param {Uint8Array} payload
 */
async function enqueueDeltaReply(spool, authority, identityHash, destination, share, payload) {
  const envelope = new Envelope(
    {
      v: "1",
      id: globalThis.crypto.randomUUID().replace(/-/g, "").slice(0, 8),
      grade: "G",
      src: [...identityHash].map((b) => b.toString(16).padStart(2, "0")).join(""),
      dst: [...destination].map((b) => b.toString(16).padStart(2, "0")).join(""),
      created: String(Math.trunc(Date.now() / 1000)),
      ttl: "604800",
      cmd: "sync-delta",
      args: `share=${share}`,
      cap: await authority.mint(RELATION_WRITE, identityHash),
    },
    payload,
  );
  await spool.enqueue(envelope);
  return envelope;
}
