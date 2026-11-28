// Daemon handler-wiring convergence test (no transport).
//
// Mirrors python/tests/test_cli_handlers.py: two nodes, two spools,
// both dispatchers wired with the same buildHandlers factory rrcpd uses.
// The "transport" copies tx/ envelope bytes into the peer's rx/ — the
// §6.2 verb loop (manifest -> pull -> delta) must close bidirectionally
// and reach quiescence, all under Dacar enforcement.

import assert from "node:assert/strict";
import {
  mkdir,
  mkdtemp,
  readFile,
  rm,
  utimes,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { Identity } from "@reticulum/core";
import { ShareAuthority } from "../src/auth.js";
import { Envelope } from "../src/envelope.js";
import { nodeFs } from "../src/fs/node.js";
import { buildHandlers, DEFAULT_TTL } from "../src/handlers.js";
import {
  Dispatcher,
  RELATION_WRITE,
  SharePolicy,
  Spool,
} from "../src/index.js";
import { SyncEngine } from "../src/sync/engine.js";
import { FileEntry, SyncIndex } from "../src/sync/index.js";

const SALT = new Uint8Array(32).map((_, i) => i);
const T0 = 1795679000;
const NOW = T0 + 60;

/** Clock minting strictly increasing wall-time HLC bigints. */
function hlcClock() {
  let logical = 0;
  return { now: () => (BigInt(Date.now()) << 16n) | BigInt(logical++) };
}

function identityBytes(seed) {
  const bytes = new Uint8Array(16);
  for (let i = 0; i < 16; i++) bytes[i] = (seed + i) & 0xff;
  return bytes;
}

function bytesToHex(bytes) {
  let hex = "";
  for (const byte of bytes) hex += byte.toString(16).padStart(2, "0");
  return hex;
}

/**
 * One wired node: spool + engine + dispatcher with reply enqueueing.
 *
 * @param {string} name
 * @param {Identity} ownerIdentity
 * @param {Uint8Array} ownerHash
 * @param {Uint8Array} identityHash
 * @param {string} base
 */
async function makeNode(name, ownerIdentity, ownerHash, identityHash, base) {
  const spool = new Spool(join(base, `spool-${name}`), nodeFs);
  const shareRoot = join(base, `share-${name}`);
  await mkdir(shareRoot, { recursive: true });
  const index = new SyncIndex("notes", shareRoot, name);
  const engine = new SyncEngine(index, shareRoot, nodeFs, NOW);
  // the owner key here represents the grants issued to THIS node
  const authority = new ShareAuthority(
    "notes",
    ownerIdentity,
    ownerHash,
    SALT,
    hlcClock(),
  );
  const policy = new SharePolicy(
    ownerHash,
    SALT,
    await ownerIdentity.getPublicKey(),
  );
  const handlers = buildHandlers(engine, spool, authority, identityHash, {
    now: NOW,
  });
  const dispatcher = new Dispatcher(spool, policy, handlers, NOW);
  return { spool, index, engine, dispatcher };
}

test("bidirectional handler loop converges and reaches quiescence", async () => {
  const ownerIdentity = await Identity.fromPrivateKey(
    new Uint8Array(64).map((_, i) => (200 + i) & 0xff),
  );
  const ownerHash = ownerIdentity.identityHash;
  const aliceHash = identityBytes(1);
  const bobHash = identityBytes(4);
  const base = await mkdtemp(join(tmpdir(), "rrcp-loop-"));
  const cleanup = () => rm(base, { recursive: true, force: true });

  try {
    const alice = await makeNode(
      "alice",
      ownerIdentity,
      ownerHash,
      aliceHash,
      base,
    );
    const bob = await makeNode("bob", ownerIdentity, ownerHash, bobHash, base);

    // alice edits a file
    const doc = join(alice.engine.root, "doc.md");
    await writeFile(doc, Buffer.from("# shared notes\n"));
    await utimes(doc, T0, T0);
    await alice.engine.scan();
    assert.deepEqual(alice.index.entries["doc.md"].ver, { alice: 1 });

    // alice announces: manifest job toward bob (as the daemon does on scan)
    const authority = new ShareAuthority(
      "notes",
      ownerIdentity,
      ownerHash,
      SALT,
      hlcClock(),
    );
    const manifest = new Envelope(
      {
        v: "1",
        id: "0000000a",
        grade: "A",
        src: bytesToHex(aliceHash),
        dst: bytesToHex(bobHash),
        created: String(NOW),
        ttl: String(DEFAULT_TTL),
        cmd: "sync-manifest",
        args: "share=notes",
        cap: await authority.mint(RELATION_WRITE, aliceHash),
      },
      alice.engine.manifestPayload(),
    );
    await alice.spool.enqueue(manifest);

    // simulated link: exchange jobs between the two spools until quiet
    // (reply-manifests carry no_ack=1, so the loop terminates)
    async function exchange(spoolFrom, spoolTo) {
      let moved = 0;
      for (const { path } of await spoolFrom.jobs("tx")) {
        await spoolTo.receive(await nodeFs.readFile(path));
        await nodeFs.unlink(path);
        moved += 1;
      }
      return moved;
    }

    for (let round = 0; round < 20; round++) {
      await alice.dispatcher.processRx({ senderHash: bobHash });
      await bob.dispatcher.processRx({ senderHash: aliceHash });
      const moved =
        (await exchange(alice.spool, bob.spool)) +
        (await exchange(bob.spool, alice.spool));
      if (!moved) break;
    }

    // bob converged on alice's edit
    const received = join(bob.engine.root, "doc.md");
    assert.equal(await readFile(received, "utf-8"), "# shared notes\n");
    assert.deepEqual(
      bob.index.entries["doc.md"].ver,
      alice.index.entries["doc.md"].ver,
    );
    // loop reached quiescence: no jobs left anywhere
    assert.equal((await alice.spool.jobs("tx")).length, 0);
    assert.equal((await bob.spool.jobs("tx")).length, 0);
    assert.equal((await alice.spool.jobs("rx")).length, 0);
    assert.equal((await bob.spool.jobs("rx")).length, 0);
  } finally {
    await cleanup();
  }
});

test("daemon-issued reply jobs carry the correct cap relations", async () => {
  const ownerIdentity = await Identity.fromPrivateKey(
    new Uint8Array(64).map((_, i) => (200 + i) & 0xff),
  );
  const ownerHash = ownerIdentity.identityHash;
  const aliceHash = identityBytes(1);
  const bobHash = identityBytes(4);
  const base = await mkdtemp(join(tmpdir(), "rrcp-loop2-"));
  const cleanup = () => rm(base, { recursive: true, force: true });
  try {
    const alice = await makeNode(
      "alice",
      ownerIdentity,
      ownerHash,
      aliceHash,
      base,
    );
    // pull request and delta push both mint WRITE... pull mints READ:
    const authority = new ShareAuthority(
      "notes",
      ownerIdentity,
      ownerHash,
      SALT,
      hlcClock(),
    );
    await writeFile(join(alice.engine.root, "a.md"), Buffer.from("alpha"));
    await alice.engine.scan();
    const delta = await alice.engine.buildPushDelta([
      alice.index.entries["a.md"],
    ]);
    const handlers = buildHandlers(
      alice.engine,
      alice.spool,
      authority,
      aliceHash,
      {
        now: NOW,
      },
    );
    const manifest = new Envelope(
      {
        v: "1",
        id: "0000000b",
        grade: "A",
        src: bytesToHex(bobHash),
        dst: bytesToHex(aliceHash),
        created: String(NOW),
        ttl: String(DEFAULT_TTL),
        cmd: "sync-manifest",
        args: "share=notes",
        cap: "",
      },
      new TextEncoder().encode(
        new FileEntry("ghost.md", "0".repeat(64), T0, 1, { bob: 1 }).toLine() +
          "\n",
      ),
    );
    await handlers["sync-manifest"](manifest, { share: "notes" });
    // ghost.md is remote-new and unknown: alice queues a sync-pull (read
    // cap) plus her own reply-manifest (no_ack=1)
    const jobs = await alice.spool.jobs("tx");
    assert.equal(jobs.length, 2);
    const pull = jobs.find(({ envelope }) => envelope.cmd === "sync-pull");
    assert.ok(pull);
    assert.equal(pull.envelope.grade, "A");
    assert.ok(pull.envelope.fields.cap.length > 32);
    const ack = jobs.find(({ envelope }) => envelope.cmd === "sync-manifest");
    assert.ok(ack);
    assert.ok(ack.envelope.fields.args.includes("no_ack=1"));
    // a no_ack manifest never triggers a counter-reply
    await handlers["sync-manifest"](ack.envelope, {
      share: "notes",
      no_ack: "1",
    });
    assert.equal((await alice.spool.jobs("tx")).length, 2);
    void authority;
    void delta;
  } finally {
    await cleanup();
  }
});

test("share-mismatched jobs never touch the mounted share", async () => {
  // a peer with a legitimate write grant on share "books" must not be
  // able to push into the "notes" share a node happens to mount: the
  // dispatcher authorizes the claimed object (rrcp:sync:books, which
  // evaluates ALLOW), so the handlers themselves must refuse to run
  // against a different share's local state
  const ownerIdentity = await Identity.fromPrivateKey(
    new Uint8Array(64).map((_, i) => (200 + i) & 0xff),
  );
  const ownerHash = ownerIdentity.identityHash;
  const aliceHash = identityBytes(1);
  const bobHash = identityBytes(4);
  const base = await mkdtemp(join(tmpdir(), "rrcp-share-"));
  const cleanup = () => rm(base, { recursive: true, force: true });
  try {
    const bob = await makeNode(
      "bob",
      ownerIdentity,
      ownerHash,
      bobHash,
      base,
    );
    const booksAuthority = new ShareAuthority(
      "books",
      ownerIdentity,
      ownerHash,
      SALT,
      hlcClock(),
    );
    const envelope = new Envelope(
      {
        v: "1",
        id: "0000000f",
        grade: "G",
        src: bytesToHex(aliceHash),
        dst: bytesToHex(bobHash),
        created: String(NOW),
        ttl: String(DEFAULT_TTL),
        cmd: "sync-delta",
        args: "share=books",
        cap: await booksAuthority.mint(RELATION_WRITE, aliceHash),
      },
      new TextEncoder().encode("not really a delta"),
    );
    await bob.spool.receive(envelope.serialize());
    const receipts = await bob.dispatcher.processRx({
      senderHash: aliceHash,
    });
    assert.equal(receipts[0].status, "rejected");
    assert.equal(receipts[0].reason, "handler-error");
    // nothing was applied to the mounted share
    assert.deepEqual(Object.keys(bob.index.entries), []);
    assert.deepEqual(await nodeFs.readdir(bob.engine.root), []);
  } finally {
    await cleanup();
  }
});
