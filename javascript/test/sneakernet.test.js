// Sneakernet exchange tests — SPEC.md §4.3.
//
// Mirrors python/tests/test_sneakernet.py: the two-phase mount
// operation (unload with dst-addressed ingest, load with
// grade/ETA/ledger policy), custody retention, media GC, junk
// consumption, and a bidirectional no-transport convergence round trip
// where a courier stick carries the §6.2 verb loop between two
// never-connected nodes, dispatched with bearer=sneakernet.

import assert from "node:assert/strict";
import { mkdtemp, rm, utimes, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { Identity } from "@reticulum/core";
import { RELATION_WRITE, ShareAuthority, SharePolicy } from "../src/auth.js";
import { Dispatcher } from "../src/dispatcher.js";
import { Envelope } from "../src/envelope.js";
import { nodeFs } from "../src/fs/node.js";
import { buildHandlers, ShareMount } from "../src/handlers.js";
import { SyncEngine } from "../src/sync/engine.js";
import { SyncIndex } from "../src/sync/index.js";
import { Exchange, inDir, ledgerDir } from "../src/sneakernet.js";
import { sha256Hex } from "../src/sha256.js";
import { Spool } from "../src/spool.js";

const SALT = new Uint8Array(32).map((_, i) => i);
const T0 = 1795679000;
const NOW = T0 + 60;
const DEFAULT_TTL = 604800;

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
 * One sneakernet node: spool + share engine + dispatcher.
 *
 * @param {string} name
 * @param {Identity} ownerIdentity
 * @param {Uint8Array} identityHash
 * @param {string} base
 */
async function makeNode(name, ownerIdentity, identityHash, base) {
  const spool = new Spool(join(base, `spool-${name}`), nodeFs);
  const shareRoot = join(base, `share-${name}`);
  const index = new SyncIndex("notes", shareRoot, name);
  const engine = new SyncEngine(index, shareRoot, nodeFs, NOW);
  const authority = new ShareAuthority("notes", ownerIdentity, SALT, hlcClock());
  const handlers = buildHandlers(
    { notes: new ShareMount(engine, authority) },
    spool,
    identityHash,
    { now: NOW },
  );
  const policy = new SharePolicy(
    ownerIdentity.identityHash,
    SALT,
    await ownerIdentity.getPublicKey(),
  );
  const dispatcher = new Dispatcher(spool, policy, handlers, NOW);
  const exchange = new Exchange(spool, dispatcher, {
    selfHashes: [identityHash],
    now: NOW,
  });
  return { spool, engine, authority, exchange };
}

/**
 * Edit a file in a node's share root and refresh its index.
 */
async function edit(node, path, text) {
  const doc = join(node.engine.root, path);
  await nodeFs.mkdir(join(doc, ".."), { recursive: true });
  await writeFile(doc, Buffer.from(text));
  await utimes(doc, T0, T0);
  await node.engine.scan();
}

async function makeStick(base) {
  const mount = join(base, "stick");
  await nodeFs.mkdir(inDir(mount), { recursive: true });
  return mount;
}

test("bidirectional convergence via courier stick", async () => {
  const ownerIdentity = await Identity.fromPrivateKey(
    new Uint8Array(64).map((_, i) => (200 + i) & 0xff),
  );
  const base = await mkdtemp(join(tmpdir(), "rrcp-sneakernet-"));
  const cleanup = () => rm(base, { recursive: true, force: true });
  try {
    const aliceHash = identityBytes(1);
    const bobHash = identityBytes(4);
    const alice = await makeNode("alice", ownerIdentity, aliceHash, base);
    const bob = await makeNode("bob", ownerIdentity, bobHash, base);
    await edit(alice, "gear/anchor-watch.md", "alice note");
    await edit(bob, "logbook/day-1.md", "bob note");

    // both sides announce their manifests before the first trip, as the
    // daemon loop would on its scan interval
    const manifestFor = async (node, fromHash, toHash) => {
      await node.spool.enqueue(
        new Envelope(
          {
            v: "1",
            id: crypto.randomUUID().slice(0, 8).replaceAll("-", ""),
            grade: "A",
            src: bytesToHex(fromHash),
            dst: bytesToHex(toHash),
            created: String(NOW),
            ttl: String(DEFAULT_TTL),
            cmd: "sync-manifest",
            args: "share=notes",
            cap: await node.authority.mint(RELATION_WRITE, fromHash),
          },
          node.engine.manifestPayload(),
        ),
      );
    };
    await manifestFor(alice, aliceHash, bobHash);
    await manifestFor(bob, bobHash, aliceHash);

    const mount = await makeStick(base);
    let movedAny = false;
    for (let round = 0; round < 20; round++) {
      const { unloaded: ua, loaded: la } = await alice.exchange.sync(mount);
      const { unloaded: ub, loaded: lb } = await bob.exchange.sync(mount);
      const moved =
        ua.ingested.length + la.loaded.length + ub.ingested.length + lb.loaded.length;
      if (moved > 0) movedAny = true;
      if (!moved) break;
    }
    assert.equal(movedAny, true);

    for (const node of [alice, bob]) {
      for (const [path, text] of [
        ["gear/anchor-watch.md", "alice note"],
        ["logbook/day-1.md", "bob note"],
      ]) {
        assert.ok(node.engine.index.entries[path], `${path} in ${node === alice ? "alice" : "bob"}`);
        assert.equal(
          Buffer.from(await nodeFs.readFile(join(node.engine.root, path))).toString("utf-8"),
          text,
        );
      }
    }
    assert.deepEqual(
      alice.engine.index.entries["gear/anchor-watch.md"].ver,
      bob.engine.index.entries["gear/anchor-watch.md"].ver,
    );

    // quiescence: another courier visit moves nothing
    const { unloaded, loaded } = await alice.exchange.sync(mount);
    assert.deepEqual(unloaded.ingested, []);
    assert.deepEqual(loaded.loaded, []);

    // the sneakernet bearer is recorded in the §5 accounting log
    const xferlog = Buffer.from(
      await nodeFs.readFile(join(bob.spool.root, "state", "xferlog")),
    ).toString("utf-8");
    assert.match(xferlog, / sneakernet /);
  } finally {
    cleanup();
  }
});

test("duplicate remount is deduplicated", async () => {
  const ownerIdentity = await Identity.fromPrivateKey(
    new Uint8Array(64).map((_, i) => (201 + i) & 0xff),
  );
  const base = await mkdtemp(join(tmpdir(), "rrcp-sneakernet-dup-"));
  const cleanup = () => rm(base, { recursive: true, force: true });
  try {
    const aliceHash = identityBytes(1);
    const bobHash = identityBytes(4);
    const alice = await makeNode("alice", ownerIdentity, aliceHash, base);
    const bob = await makeNode("bob", ownerIdentity, bobHash, base);
    await edit(alice, "gear/anchor-watch.md", "alice note");
    await alice.spool.enqueue(
      new Envelope(
        {
          v: "1",
          id: "0000000b",
          grade: "A",
          src: bytesToHex(aliceHash),
          dst: bytesToHex(bobHash),
          created: String(NOW),
          ttl: String(DEFAULT_TTL),
          cmd: "sync-manifest",
          args: "share=notes",
          cap: await alice.authority.mint(RELATION_WRITE, aliceHash),
        },
        alice.engine.manifestPayload(),
      ),
    );
    const mount = await makeStick(base);
    await alice.exchange.sync(mount);
    const carriedName = (await nodeFs.readdir(inDir(mount))).sort()[0];
    const carried = await nodeFs.readFile(join(inDir(mount), carriedName));

    const first = await bob.exchange.unload(mount);
    assert.deepEqual(
      first.receipts.map((r) => r.status),
      ["delivered"],
    );

    // the courier re-inserts the same stick at bob before departing:
    // replay protection consumes the envelope as a duplicate
    await nodeFs.writeFile(join(inDir(mount), carriedName), carried);
    const second = await bob.exchange.unload(mount);
    assert.deepEqual(
      second.receipts.map((r) => r.status),
      ["duplicate"],
    );
    assert.equal(second.receipts.length, 1);
  } finally {
    cleanup();
  }
});

test("custody retained until return trip and ledger prevents re-offering", async () => {
  const ownerIdentity = await Identity.fromPrivateKey(
    new Uint8Array(64).map((_, i) => (202 + i) & 0xff),
  );
  const base = await mkdtemp(join(tmpdir(), "rrcp-sneakernet-custody-"));
  const cleanup = () => rm(base, { recursive: true, force: true });
  try {
    const aliceHash = identityBytes(1);
    const bobHash = identityBytes(4);
    const alice = await makeNode("alice", ownerIdentity, aliceHash, base);
    const bob = await makeNode("bob", ownerIdentity, bobHash, base);
    // an envelope aimed at bob, carrying a (here invalid-cap) delta with
    // the custody flag: retention semantics are the subject, not the cap
    const job = new Envelope(
      {
        v: "1",
        id: "0000000c",
        grade: "G",
        src: bytesToHex(aliceHash),
        dst: bytesToHex(bobHash),
        created: String(NOW),
        ttl: String(DEFAULT_TTL),
        flags: "custody",
        cmd: "sync-delta",
        args: "share=notes",
        cap: "x",
      },
      new Uint8Array([1, 2, 3]),
    );
    await alice.spool.enqueue(job);

    const mount = await makeStick(base);
    const { loaded } = await alice.exchange.sync(mount);
    assert.deepEqual(loaded.loaded, [job.id]);
    assert.deepEqual(loaded.custody, [job.id]);
    // custody retention: the local copy waits for the return CCS (§4.2)
    assert.equal((await alice.spool.jobs("tx")).length, 0);
    assert.equal((await nodeFs.readdir(join(alice.spool.root, "custody"))).length, 1);

    await bob.exchange.sync(mount);

    // when alice re-queues the identical job (custody retry), bob's
    // ingest ledger on the stick prevents re-offering it
    await alice.spool.enqueue(job);
    const retry = await alice.exchange.load(mount);
    assert.deepEqual(retry.loaded, []);
    assert.equal(retry.skippedLedger, 1);
    assert.deepEqual(await nodeFs.readdir(inDir(mount)), []);
  } finally {
    cleanup();
  }
});

/** Fixture envelope builder for the policy scenarios. */
function policyEnvelope(id, dst, { grade = "G", created = String(NOW), ttl = String(DEFAULT_TTL), payload = new Uint8Array([1]) } = {}) {
  return new Envelope(
    {
      v: "1",
      id,
      grade,
      src: bytesToHex(identityBytes(9)),
      dst: bytesToHex(dst),
      created,
      ttl,
      cmd: "sync-delta",
      args: "share=notes",
      cap: "x",
    },
    payload,
  );
}

test("eta skips jobs expiring in transit", async () => {
  const base = await mkdtemp(join(tmpdir(), "rrcp-sneakernet-eta-"));
  const cleanup = () => rm(base, { recursive: true, force: true });
  try {
    const spool = new Spool(join(base, "spool"), nodeFs);
    const exchange = new Exchange(spool, null, { selfHashes: [identityBytes(2)], now: NOW });
    const doomed = policyEnvelope("0000000d", identityBytes(4), { ttl: "3600" });
    await spool.enqueue(doomed);
    const mount = await makeStick(base);
    const result = await exchange.load(mount, { etaSeconds: 7200 });
    assert.deepEqual(result.loaded, []);
    assert.equal(result.skippedEta, 1);
    assert.equal((await spool.jobs("tx")).length, 1); // untouched for a faster bearer
    // without the ETA the same job loads
    const ok = await exchange.load(mount);
    assert.deepEqual(ok.loaded, [doomed.id]);
  } finally {
    cleanup();
  }
});

test("grade policy skips bulk over max grade", async () => {
  const base = await mkdtemp(join(tmpdir(), "rrcp-sneakernet-grade-"));
  const cleanup = () => rm(base, { recursive: true, force: true });
  try {
    const spool = new Spool(join(base, "spool"), nodeFs);
    const exchange = new Exchange(spool, null, {
      selfHashes: [identityBytes(2)],
      maxGrade: "G",
      now: NOW,
    });
    const bulk = policyEnvelope("0000000e", identityBytes(4), {
      grade: "W",
      payload: new Uint8Array(10).fill(1),
    });
    const normal = policyEnvelope("0000000f", identityBytes(4), {
      payload: new Uint8Array([2]),
    });
    await spool.enqueue(bulk);
    await spool.enqueue(normal);
    const result = await exchange.load(await makeStick(base));
    assert.deepEqual(result.loaded, [normal.id]);
    assert.equal(result.skippedGrade, 1);
    assert.deepEqual(
      (await spool.jobs("tx")).map(({ envelope }) => envelope.id),
      [bulk.id],
    );
  } finally {
    cleanup();
  }
});

test("budget covers the whole envelope, header included", async () => {
  const base = await mkdtemp(join(tmpdir(), "rrcp-sneakernet-budget-"));
  const cleanup = () => rm(base, { recursive: true, force: true });
  try {
    const spool = new Spool(join(base, "spool"), nodeFs);
    const exchange = new Exchange(spool, null, {
      selfHashes: [identityBytes(2)],
      maxBytes: 0,
      now: NOW,
    });
    const big = policyEnvelope("0000000e", identityBytes(4), {
      payload: new Uint8Array(100).fill(1),
    });
    const small = policyEnvelope("0000000f", identityBytes(4), {
      payload: new Uint8Array([2]),
    });
    await spool.enqueue(big);
    await spool.enqueue(small);
    exchange.maxBytes = small.serialize().length;
    const result = await exchange.load(await makeStick(base));
    assert.deepEqual(result.loaded, [small.id]);
    assert.equal(result.skippedBudget, 1);
  } finally {
    cleanup();
  }
});

test("foreign destination is left riding for a later hop", async () => {
  const base = await mkdtemp(join(tmpdir(), "rrcp-sneakernet-foreign-"));
  const cleanup = () => rm(base, { recursive: true, force: true });
  try {
    const spool = new Spool(join(base, "spool"), nodeFs);
    const exchange = new Exchange(spool, null, { selfHashes: [identityBytes(2)], now: NOW });
    const elsewhere = policyEnvelope("00000010", identityBytes(11));
    await spool.enqueue(elsewhere);
    const mount = await makeStick(base);
    const { loaded } = await exchange.sync(mount);
    assert.deepEqual(loaded.loaded, [elsewhere.id]);
    // not addressed to this relay: the unload leaves it riding the stick
    assert.deepEqual(await nodeFs.readdir(inDir(mount)), [elsewhere.filename]);
  } finally {
    cleanup();
  }
});

test("expired media cargo is deleted on mount", async () => {
  const base = await mkdtemp(join(tmpdir(), "rrcp-sneakernet-expired-"));
  const cleanup = () => rm(base, { recursive: true, force: true });
  try {
    const spool = new Spool(join(base, "spool"), nodeFs);
    const exchange = new Exchange(spool, null, { selfHashes: [identityBytes(2)], now: NOW });
    const stale = policyEnvelope("00000011", identityBytes(4), {
      created: String(T0 - 100),
      ttl: "50",
    });
    const mount = await makeStick(base);
    await nodeFs.writeFile(join(inDir(mount), stale.filename), stale.serialize());
    const result = await exchange.load(mount);
    assert.equal(result.expired, 1);
    assert.deepEqual(await nodeFs.readdir(inDir(mount)), []);
  } finally {
    cleanup();
  }
});

test("junk is consumed and valid neighbors ingest with ledger marks", async () => {
  const base = await mkdtemp(join(tmpdir(), "rrcp-sneakernet-junk-"));
  const cleanup = () => rm(base, { recursive: true, force: true });
  try {
    const spool = new Spool(join(base, "spool"), nodeFs);
    const exchange = new Exchange(spool, null, { selfHashes: [identityBytes(4)], now: NOW });
    const good = new Envelope({
      v: "1",
      id: "00000012",
      grade: "A",
      src: bytesToHex(identityBytes(9)),
      dst: bytesToHex(identityBytes(4)),
      created: String(NOW),
      ttl: String(DEFAULT_TTL),
      cmd: "sync-manifest",
      args: "share=notes",
      cap: "x",
    });
    const mount = await makeStick(base);
    await nodeFs.writeFile(join(inDir(mount), "garbage.rrcp"), Buffer.from("not an envelope\n\nat all"));
    // a stray non-envelope file is ignored, not consumed
    await nodeFs.writeFile(join(inDir(mount), "README.txt"), Buffer.from("courier notes"));
    await nodeFs.writeFile(join(inDir(mount), good.filename), good.serialize());
    const result = await exchange.unload(mount);
    assert.equal(result.junk, 1);
    assert.deepEqual(result.ingested, [good.id]);
    assert.deepEqual(await nodeFs.readdir(inDir(mount)), ["README.txt"]);
    assert.deepEqual(
      (await spool.jobs("rx")).map(({ envelope }) => envelope.id),
      [good.id],
    );
    // the ingest ledger records the digest of the carried bytes
    await nodeFs.stat(join(ledgerDir(mount), sha256Hex(good.serialize())));
  } finally {
    cleanup();
  }
});
