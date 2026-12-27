// Content-sync receiver tests — profiles/content-sync.md §4.1.
// Mirrors python/tests/test_content_sync.py: the batch parser (framing,
// sha256, refs), the ContentStore class semantics (replace/ttl/append/
// rev rules, invalid-vs-stale), and the authorized dispatch path: a
// content-sync envelope with a Dacar write cap on rrcp:content:feeds
// applies through the Dispatcher.

import assert from "node:assert/strict";
import { mkdir, mkdtemp, readdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { after } from "node:test";

import { Identity } from "@reticulum/core";

import {
  MissingCapError,
  ProvisionedCaps,
  ShareAuthority,
  SharePolicy,
} from "../src/auth.js";
import { BatchParseError, ContentStore, parseBatch } from "../src/content.js";
import { Dispatcher } from "../src/dispatcher.js";
import { Envelope } from "../src/envelope.js";
import { buildHandlers } from "../src/handlers.js";
import { nodeFs } from "../src/fs/node.js";
import { sha256Hex } from "../src/sha256.js";
import { Spool } from "../src/spool.js";
import { SyncEngine } from "../src/sync/engine.js";
import { SyncIndex } from "../src/sync/index.js";

const SALT = new Uint8Array(32).map((_, i) => i);
const T0 = 1795679000;

/** Directories created by tempRoot(); removed once after the suite. */
const TEMP_ROOTS = [];
after(async () => {
  await Promise.all(
    TEMP_ROOTS.map((root) => rm(root, { recursive: true, force: true })),
  );
});

async function tempRoot() {
  const root = await mkdtemp(join(tmpdir(), "rrcp-content-"));
  TEMP_ROOTS.push(root);
  return root;
}

/** @param {string} name @param {number} rev */
function slotNdb(name, rev) {
  return new TextEncoder().encode(`slot=${name}\nrev=${rev}\n`);
}

/**
 * One `#!`-framed block with a correct payload sha256 header field.
 *
 * @param {string} kind
 * @param {Uint8Array} payload
 * @param {Record<string, string>} fields
 * @returns {Uint8Array}
 */
function block(kind, payload, fields = {}) {
  const header =
    `#! ${kind} ${payload.length} ` +
    Object.entries({ sha256: sha256Hex(payload), ...fields })
      .map(([k, v]) => `${k}=${v}`)
      .join(" ") +
    "\n";
  return concat(new TextEncoder().encode(header), payload);
}

/** @param {Uint8Array[]} parts @returns {Uint8Array} */
function concat(...parts) {
  const total = parts.reduce((n, part) => n + part.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

/** @param {Uint8Array} bytes @returns {string} */
function bytesToHex(bytes) {
  let hex = "";
  for (const byte of bytes) hex += byte.toString(16).padStart(2, "0");
  return hex;
}

/** @param {string} path @returns {Promise<boolean>} */
async function pathExists(path) {
  try {
    await stat(path);
    return true;
  } catch {
    return false;
  }
}

/** Deterministic 64-byte private key material: x25519 ‖ ed25519. */
function seed(offset) {
  return new Uint8Array(64).map((_, i) => (offset + i) & 0xff);
}

/** @param {number} offset @returns {Promise<Identity>} */
async function makeIdentity(offset) {
  return Identity.fromPrivateKey(seed(offset));
}

// -- parser -----------------------------------------------------------------

test("parseBatch parses blocks and refs", () => {
  const slot = slotNdb("weather", 41);
  const body = new TextEncoder().encode("# Article\n\nbody text\n");
  const payload = concat(
    block("slot", slot, { name: "weather", rev: "41" }),
    block("article", body, { url_hash: "1a2b3c4d5e6f7a8b", rev: "3" }),
    new TextEncoder().encode(
      "refs=feed-x:1a2b3c4d5e6f7a8b feed-y:0badc0de00000000\n",
    ),
  );
  const { blocks, refs } = parseBatch(payload);
  assert.deepEqual(
    blocks.map((b) => b.kind),
    ["slot", "article"],
  );
  assert.equal(blocks[0].fields.name, "weather");
  assert.deepEqual(blocks[0].payload, slot);
  assert.deepEqual(blocks[1].payload, body);
  assert.deepEqual(refs, [
    ["feed-x", "1a2b3c4d5e6f7a8b"],
    ["feed-y", "0badc0de00000000"],
  ]);
});

test("parseBatch rejects a sha256 mismatch", () => {
  const payload = block("slot", new TextEncoder().encode("AAAAA"), {
    name: "x",
    rev: "1",
    sha256: "00".repeat(32),
  });
  assert.throws(() => parseBatch(payload), BatchParseError);
});

test("parseBatch rejects a truncated block", () => {
  // declare 100 bytes but deliver only 5: splice the header ourselves
  const header = new TextEncoder().encode(
    `#! slot 100 name=x rev=1 sha256=${"a".repeat(64)}\n`,
  );
  assert.throws(
    () => parseBatch(concat(header, new TextEncoder().encode("short"))),
    BatchParseError,
  );
});

test("parseBatch rejects an unparseable line", () => {
  assert.throws(
    () => parseBatch(new TextEncoder().encode("hello world\n")),
    BatchParseError,
  );
});

// -- store ------------------------------------------------------------------

test("ContentStore slot replace semantics: strictly-newer rev wins", async () => {
  const root = await tempRoot();
  const store = new ContentStore(root, { now: T0 });
  for (const rev of ["1", "3"]) {
    await store.applyBatch(
      block("slot", slotNdb("weather", Number(rev)), { name: "weather", rev }),
    );
  }
  const stored = new TextDecoder().decode(
    await readFile(join(root, "slots", "weather.ndb")),
  );
  assert.ok(stored.includes("rev=3"));
});

test("ContentStore ignores an older slot rev as stale", async () => {
  const root = await tempRoot();
  const store = new ContentStore(root, { now: T0 });
  await store.applyBatch(block("slot", slotNdb("weather", 3), { name: "weather", rev: "3" }));
  const stats = await store.applyBatch(
    block("slot", slotNdb("weather", 1), { name: "weather", rev: "1" }),
  );
  assert.equal(stats.stale, 1);
  const stored = new TextDecoder().decode(
    await readFile(join(root, "slots", "weather.ndb")),
  );
  assert.ok(stored.includes("rev=3"));
});

test("ContentStore dedups items by the slot's monotonic cursor", async () => {
  const root = await tempRoot();
  const store = new ContentStore(root, { now: T0 });
  const row = new TextEncoder().encode(
    "guid_hash=9f01 url_hash=1a2b3c4d5e6f7a8b title=Hi\n",
  );
  const first = block("item", row, {
    slot: "feed-x",
    cursor: "1042",
    guid_hash: "9f01",
    url_hash: "1a2b3c4d5e6f7a8b",
  });
  await store.applyBatch(first);
  // the same cursor again: stale
  assert.equal((await store.applyBatch(first)).stale, 1);
  // a newer cursor: applied
  assert.equal(
    (
      await store.applyBatch(
        block("item", row, { slot: "feed-x", cursor: "1043" }),
      )
    ).items,
    1,
  );
  assert.ok(await pathExists(join(root, "items", "feed-x", "1042.ndb")));
  assert.ok(await pathExists(join(root, "items", "feed-x", "1043.ndb")));
});

test("ContentStore article rev semantics and pool layout", async () => {
  const root = await tempRoot();
  const store = new ContentStore(root, { now: T0 });
  const body1 = new TextEncoder().encode("# v1\n");
  const body2 = new TextEncoder().encode("# v2\n");
  await store.applyBatch(
    block("article", body1, { url_hash: "1a2b3c4d5e6f7a8b", rev: "1" }),
  );
  assert.equal(
    (
      await store.applyBatch(
        block("article", body1, { url_hash: "1a2b3c4d5e6f7a8b", rev: "1" }),
      )
    ).stale,
    1,
  );
  await store.applyBatch(
    block("article", body2, { url_hash: "1a2b3c4d5e6f7a8b", rev: "2" }),
  );
  assert.deepEqual(
    new Uint8Array(await readFile(join(root, "web", "1a2b3c4d5e6f7a8b", "body.md"))),
    body2,
  );
  const meta = new TextDecoder().decode(
    await readFile(join(root, "web", "1a2b3c4d5e6f7a8b", "meta.ndb")),
  );
  assert.ok(meta.includes("rev=2"));
});

test("ContentStore counts a bad url_hash invalid, stores nothing", async () => {
  const root = await tempRoot();
  const store = new ContentStore(root, { now: T0 });
  const stats = await store.applyBatch(
    block("article", new TextEncoder().encode("# x\n"), {
      url_hash: "ZZZZ",
      rev: "1",
    }),
  );
  assert.equal(stats.invalid, 1);
  assert.equal(await pathExists(join(root, "web")), false);
});

test("ContentStore counts a malformed record invalid, not stale", async () => {
  const root = await tempRoot();
  const store = new ContentStore(root, { now: T0 });
  // missing rev: a validation failure, not an older revision
  const stats = await store.applyBatch(
    block("slot", new TextEncoder().encode("nonsense"), { name: "weather" }),
  );
  assert.equal(stats.invalid, 1);
  assert.equal(stats.stale, 0);
  assert.equal(await pathExists(join(root, "slots", "weather.ndb")), false);
});

test("ContentStore records refs.tsv per batch", async () => {
  const root = await tempRoot();
  const store = new ContentStore(root, { now: T0 });
  await store.applyBatch(
    concat(
      block("article", new TextEncoder().encode("# x\n"), {
        url_hash: "1a2b3c4d5e6f7a8b",
        rev: "1",
      }),
      new TextEncoder().encode("refs=feed-x:1a2b3c4d5e6f7a8b\n"),
    ),
  );
  assert.equal(
    new TextDecoder().decode(await readFile(join(root, "state", "refs.tsv"))),
    "feed-x\t1a2b3c4d5e6f7a8b\n",
  );
});

// -- authorized dispatch ------------------------------------------------------

/**
 * One wired node: spool + content store + dispatcher with the same
 * buildHandlers factory rrcpd uses. The returned authority mints test
 * grants as the owner; the dispatcher enforces them against the policy.
 */
async function wiredDispatcher() {
  const base = await tempRoot();
  const owner = await makeIdentity(200);
  const peer = await makeIdentity(300);
  const spool = new Spool(join(base, "spool"));
  const policy = new SharePolicy(
    owner.identityHash,
    SALT,
    await owner.getPublicKey(),
  );
  const contentStore = new ContentStore(join(base, "content"), { now: T0 });
  const handlers = buildHandlers({}, spool, peer.identityHash, {
    now: T0,
    contentStore,
  });
  const dispatcher = new Dispatcher(spool, policy, handlers, T0);
  const authority = new ShareAuthority("feeds", owner, SALT);
  return { base, owner, peer, spool, dispatcher, contentStore, authority };
}

/**
 * @param {ReturnType<wiredDispatcher>} node
 * @param {string} cap
 * @param {string} id
 */
async function enqueueContentSync(node, cap, id) {
  const payload = new TextEncoder().encode("slot=feed-x\nrev=7\n");
  await node.spool.receive(
    new Envelope(
      {
        v: "1",
        id,
        grade: "G",
        src: bytesToHex(node.peer.identityHash),
        dst: bytesToHex(node.peer.identityHash),
        created: String(T0),
        ttl: "3600",
        cmd: "content-sync",
        args: "slot=feed-x rev=7",
        cap,
      },
      block("slot", payload, { name: "feed-x", rev: "7" }),
    ).serialize(),
  );
}

test("a content-sync envelope with a write cap dispatches into the store", async () => {
  const node = await wiredDispatcher();
  const cap = await node.authority.mintGrant(
    "rrcp:content:feeds",
    "write",
    node.peer.identityHash,
  );
  await enqueueContentSync(node, cap, "cacafe01");
  const receipts = await node.dispatcher.processRx({
    senderHash: node.peer.identityHash,
  });
  assert.equal(receipts[0].status, "delivered");
  const stored = new TextDecoder().decode(
    await readFile(join(node.base, "content", "slots", "feed-x.ndb")),
  );
  assert.ok(stored.includes("rev=7"));
});

test("a content-sync envelope without a valid grant is cap-denied", async () => {
  const node = await wiredDispatcher();
  // a cap granted to a different principal: present, but does not
  // authorize this sender
  const outsider = await makeIdentity(400);
  const cap = await node.authority.mintGrant(
    "rrcp:content:feeds",
    "write",
    outsider.identityHash,
  );
  await enqueueContentSync(node, cap, "cacafe02");
  const receipts = await node.dispatcher.processRx({
    senderHash: node.peer.identityHash,
  });
  assert.equal(receipts[0].status, "rejected");
  assert.equal(receipts[0].reason, "cap-denied");
  assert.equal(
    await pathExists(join(node.base, "content", "slots", "feed-x.ndb")),
    false,
  );
});

// -- read-only mount ----------------------------------------------------------

test("a read-only mount skips the proactive manifest instead of crashing", async () => {
  const base = await tempRoot();
  const owner = await makeIdentity(200);
  const spool = new Spool(join(base, "spool"));
  const shareRoot = join(base, "share");
  const engine = new SyncEngine(
    new SyncIndex("notes", shareRoot, "ro"),
    shareRoot,
    nodeFs,
    T0,
  );
  // no provisioned tokens at all: every mint throws MissingCapError
  const authority = new ProvisionedCaps(
    owner.identityHash,
    SALT,
    await owner.getPublicKey(),
    owner.identityHash,
  );
  await spool.ready;
  const handlers = buildHandlers(
    { notes: { engine, authority } },
    spool,
    owner.identityHash,
    { now: T0 },
  );
  // handler-level: the reply path swallows the missing write cap
  const envelope = new Envelope(
    {
      v: "1",
      id: "cacafe03",
      grade: "A",
      src: bytesToHex(owner.identityHash),
      dst: bytesToHex(owner.identityHash),
      created: String(T0),
      ttl: "3600",
      cmd: "sync-manifest",
      args: "share=notes base_seq=1 new_seq=2",
      cap: "",
    },
    new Uint8Array(0), // empty manifest: no pulls, no deltas, reply only
  );
  await handlers["sync-manifest"](envelope, {
    share: "notes",
    base_seq: "1",
    new_seq: "2",
  });
  assert.deepEqual(await spool.jobs("tx"), []);
  // and the error itself is the MissingCapError the guards expect
  await assert.rejects(
    () => authority.mint("write", owner.identityHash),
    MissingCapError,
  );
});

// -- collection derivation + content-fetch (§4.3) -----------------------------

import {
  RELATION_EXECUTE,
  authorizationTarget,
  contentCollection,
} from "../src/auth.js";
import { refusedAddress, ssrfCheckUrl, writeFetchJob } from "../src/content.js";

test("collection derivation precedence: collection= arg, slot naming, kind mapping", () => {
  const cases = [
    [{ slot: "feed-x", collection: "weather" }, "weather"],
    [{ slot: "feed-x" }, "feeds"],
    [{ slot: "weather" }, "weather"],
    [{ slot: "tides-morning" }, "weather"],
    [{ kind: "article" }, "feeds"],
    [{ kind: "image" }, "feeds"],
    [{ kind: "book" }, "books"],
    [{ kind: "book", collection: "ebooks" }, "ebooks"],
    [{}, "feeds"],
    [null, "feeds"],
  ];
  for (const [args, expected] of cases) {
    assert.equal(contentCollection(args), expected, JSON.stringify(args));
  }
});

test("content-fetch authorizes execute on the kind's collection", () => {
  const [objectId, relation] = authorizationTarget("content-fetch", {
    url: "https://example.com/x",
    kind: "book",
  });
  assert.equal(objectId, "rrcp:content:books");
  assert.equal(relation, RELATION_EXECUTE);
});

test("ssrf guard: public http allowed, refused schemes and ranges rejected", async () => {
  await ssrfCheckUrl("https://example.com/marine/yanmar-cooling", {
    resolve: () => ["93.184.216.34"],
  });
  const refused = [
    ["http://127.0.0.1/x", ["127.0.0.1"]],
    ["http://169.254.169.254/meta", ["169.254.169.254"]], // cloud metadata
    ["http://10.0.0.1/x", ["10.0.0.1"]],
    ["http://192.168.2.140/x", ["192.168.2.140"]],
    ["http://[::1]/x", ["::1"]],
    ["http://[fc00::1]/x", ["fc00::1"]],
    ["http://[::ffff:127.0.0.1]/x", ["::ffff:127.0.0.1"]], // v4-mapped
    ["ftp://example.com/x", ["93.184.216.34"]],
    ["http://user:pw@example.com/x", ["93.184.216.34"]], // credentials
  ];
  for (const [url, resolved] of refused) {
    await assert.rejects(
      () => ssrfCheckUrl(url, { resolve: () => resolved }),
      /url-unsafe:/,
      url,
    );
  }
  await assert.rejects(
    () => ssrfCheckUrl("not-a-url", { resolve: () => [] }),
    /url-unsafe:/,
  );
});

test("refusedAddress classifies v4, v6, and v4-mapped addresses", () => {
  const refused = ["127.0.0.1", "10.1.2.3", "172.16.0.9", "192.168.0.2", "169.254.169.254", "224.0.0.1", "240.0.0.1", "255.255.255.255", "0.0.0.0", "::1", "::", "fe80::1", "fc00::1", "fd00::5", "ff02::1", "::ffff:10.0.0.1"];
  for (const address of refused) assert.equal(refusedAddress(address), true, address);
  const allowed = ["93.184.216.34", "8.8.8.8", "2606:4700::1111", "2001:db8::10"];
  for (const address of allowed) assert.equal(refusedAddress(address), false, address);
});

test("writeFetchJob drops sequenced reader/fetch .msg files", async () => {
  const base = await tempRoot();
  const inbox = join(base, "out", "fetch");
  const path = await writeFetchJob(inbox, "https://example.com/a", "article");
  assert.match(path.split("/").pop(), /^\d{8}\.msg$/);
  const content = new TextDecoder().decode(await readFile(path));
  assert.ok(content.includes("schema: reader/fetch\n"));
  assert.ok(content.includes("url: https://example.com/a\n"));
  assert.ok(content.includes("kind: article\n"));
  assert.ok(content.trimEnd().endsWith("--end--"));
  // the sequence increments
  const second = await writeFetchJob(inbox, "https://example.com/b", "book");
  assert.ok(second.split("/").pop().startsWith("00000002"));
});

test("writeFetchJob continues the sequence from existing files", async () => {
  const base = await tempRoot();
  const inbox = join(base, "out", "fetch");
  await mkdir(inbox, { recursive: true });
  await writeFile(
    join(inbox, "00000041.msg"),
    "schema: reader/fetch\nid: x\n\nurl: https://old/\nkind: article\n--end--\n",
  );
  const path = await writeFetchJob(inbox, "https://example.com/new", "article");
  assert.ok(path.split("/").pop().startsWith("00000042"));
});

test("a content-fetch envelope with the execute cap lands a job file", async () => {
  const base = await tempRoot();
  const owner = await makeIdentity(200);
  const peer = await makeIdentity(300);
  const spool = new Spool(join(base, "spool"));
  await spool.ready;
  const policy = new SharePolicy(
    owner.identityHash,
    SALT,
    await owner.getPublicKey(),
  );
  const inbox = join(base, "gateway-inbox");
  const handlers = buildHandlers({}, spool, peer.identityHash, {
    now: T0,
    fetchInbox: inbox,
  });
  const dispatcher = new Dispatcher(spool, policy, handlers, T0);
  const authority = new ShareAuthority("feeds", owner, SALT);
  const cap = await authority.mintGrant(
    "rrcp:content:feeds",
    "execute",
    peer.identityHash,
  );
  await spool.receive(
    new Envelope(
      {
        v: "1",
        id: "cafebeef",
        grade: "A",
        src: bytesToHex(peer.identityHash),
        dst: bytesToHex(peer.identityHash),
        created: String(T0),
        ttl: "86400",
        cmd: "content-fetch",
        args: "url=https://bergie.iki.fi/blog/some-post/ kind=article",
        cap,
      },
      new Uint8Array(0),
    ).serialize(),
  );
  const receipts = await dispatcher.processRx({ senderHash: peer.identityHash });
  assert.equal(receipts[0].status, "delivered");
  const jobs = await readdir(inbox);
  assert.equal(jobs.length, 1);
  const content = new TextDecoder().decode(await readFile(join(inbox, jobs[0])));
  assert.ok(content.includes("url: https://bergie.iki.fi/blog/some-post/"));
  assert.ok(content.includes("kind: article"));
});

test("a content-fetch URL refusing the guard rejects as handler-error", async () => {
  const base = await tempRoot();
  const owner = await makeIdentity(200);
  const peer = await makeIdentity(300);
  const spool = new Spool(join(base, "spool"));
  await spool.ready;
  const policy = new SharePolicy(
    owner.identityHash,
    SALT,
    await owner.getPublicKey(),
  );
  const inbox = join(base, "gateway-inbox");
  const handlers = buildHandlers({}, spool, peer.identityHash, {
    now: T0,
    fetchInbox: inbox,
  });
  const dispatcher = new Dispatcher(spool, policy, handlers, T0);
  const authority = new ShareAuthority("feeds", owner, SALT);
  const cap = await authority.mintGrant(
    "rrcp:content:feeds",
    "execute",
    peer.identityHash,
  );
  await spool.receive(
    new Envelope(
      {
        v: "1",
        id: "cafebef0",
        grade: "A",
        src: bytesToHex(peer.identityHash),
        dst: bytesToHex(peer.identityHash),
        created: String(T0),
        ttl: "86400",
        cmd: "content-fetch",
        args: "url=http://127.0.0.1:8080/admin kind=article",
        cap,
      },
      new Uint8Array(0),
    ).serialize(),
  );
  const receipts = await dispatcher.processRx({ senderHash: peer.identityHash });
  assert.equal(receipts[0].status, "rejected");
  assert.ok(receipts[0].reason.includes("handler-error"));
  assert.equal(await pathExists(inbox), false);
});

test("a book fetch with a feeds execute cap is cap-denied", async () => {
  const base = await tempRoot();
  const owner = await makeIdentity(200);
  const peer = await makeIdentity(300);
  const spool = new Spool(join(base, "spool"));
  await spool.ready;
  const policy = new SharePolicy(
    owner.identityHash,
    SALT,
    await owner.getPublicKey(),
  );
  const inbox = join(base, "gateway-inbox");
  const handlers = buildHandlers({}, spool, peer.identityHash, {
    now: T0,
    fetchInbox: inbox,
  });
  const dispatcher = new Dispatcher(spool, policy, handlers, T0);
  const authority = new ShareAuthority("feeds", owner, SALT);
  const cap = await authority.mintGrant(
    "rrcp:content:feeds",
    "execute",
    peer.identityHash,
  );
  await spool.receive(
    new Envelope(
      {
        v: "1",
        id: "cafebef1",
        grade: "A",
        src: bytesToHex(peer.identityHash),
        dst: bytesToHex(peer.identityHash),
        created: String(T0),
        ttl: "86400",
        cmd: "content-fetch",
        args: "url=https://example.org/book.pdf kind=book",
        cap,
      },
      new Uint8Array(0),
    ).serialize(),
  );
  const receipts = await dispatcher.processRx({ senderHash: peer.identityHash });
  assert.equal(receipts[0].status, "rejected");
  assert.equal(receipts[0].reason, "cap-denied");
});
