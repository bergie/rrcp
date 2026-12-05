// Out-of-band provisioning pair (§9.4) and §5 receipt paper fields.
//
// Mirrors python/tests/test_provisioning.py: the state/anchors /
// state/cap-salt provisioning pair (resolution order, absent-file
// fallback to the local identity, fail-closed empty anchors,
// multi-anchor policies), and the §5 receipt's `paper` fields — the
// unsealed contents a cmd=lxm job surfaces so hosts whose policy store
// lives above the dispatcher can apply the same verified operations.

import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { Identity } from "@reticulum/core";
import { RELATION_WRITE, ShareAuthority, SharePolicy, ownerHashFromPublicKey } from "../src/auth.js";
import { Dispatcher } from "../src/dispatcher.js";
import { Envelope } from "../src/envelope.js";
import { Spool } from "../src/spool.js";
import { nodeFs } from "../src/fs/node.js";
import { sealPolicyPayload } from "../src/commands/lxm.js";
import {
  ProvisioningError,
  loadAnchors,
  loadSalt,
  policyFromSpool,
  writeAnchors,
  writeSalt,
} from "../src/provisioning.js";

const SALT = Uint8Array.from({ length: 32 }, (_, i) => i);
const NOW = 1795680000;

function peer(seed = 3) {
  return Uint8Array.from({ length: 16 }, (_, i) => seed + i);
}

async function tempDir() {
  return await mkdtemp(join(tmpdir(), "rrcp-provisioning-"));
}

test("anchors and salt round trip", async () => {
  const dir = await tempDir();
  try {
    await writeAnchors(nodeFs, dir, [peer(1), peer(4)]);
    await writeSalt(nodeFs, dir, SALT);
    const anchors = await loadAnchors(nodeFs, dir);
    assert.equal(anchors.length, 2);
    assert.deepEqual(anchors[0], peer(1));
    assert.deepEqual(anchors[1], peer(4));
    const salt = await loadSalt(nodeFs, dir);
    assert.deepEqual(salt, SALT);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("absent files yield null", async () => {
  const dir = await tempDir();
  try {
    assert.equal(await loadAnchors(nodeFs, dir), null);
    assert.equal(await loadSalt(nodeFs, dir), null);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("malformed files rejected", async () => {
  const dir = await tempDir();
  try {
    await nodeFs.mkdir(join(dir, "state"), { recursive: true });
    await nodeFs.writeFile(
      join(dir, "state", "anchors"),
      new TextEncoder().encode("not-a-hash\n"),
    );
    await assert.rejects(() => loadAnchors(nodeFs, dir), ProvisioningError);
    await nodeFs.writeFile(
      join(dir, "state", "cap-salt"),
      new TextEncoder().encode("zz\n"),
    );
    await assert.rejects(() => loadSalt(nodeFs, dir), ProvisioningError);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("policy from spool prefers the provisioned files", async () => {
  const dir = await tempDir();
  try {
    // provision a DIFFERENT salt than the CLI fallback: the file wins
    const fileSalt = Uint8Array.from({ length: 32 }, () => 0xaa);
    await writeAnchors(nodeFs, dir, [peer(1)]);
    await writeSalt(nodeFs, dir, fileSalt);
    const policy = await policyFromSpool(nodeFs, dir, {
      ownerHash: peer(9),
      salt: SALT,
    });
    assert.deepEqual(policy.salt, fileSalt);
    assert.deepEqual(policy.anchors, [peer(1)]);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("absent anchors fall back to the local identity", async () => {
  const dir = await tempDir();
  try {
    const policy = await policyFromSpool(nodeFs, dir, { identityHash: peer(9) });
    assert.deepEqual(policy.anchors, [peer(9)]);
    // the CLI owner hash wins over the identity fallback when given
    const ownerPolicy = await policyFromSpool(nodeFs, dir, {
      ownerHash: peer(1),
      identityHash: peer(9),
    });
    assert.deepEqual(ownerPolicy.anchors, [peer(1)]);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("empty anchors fail closed", async () => {
  const dir = await tempDir();
  try {
    await writeAnchors(nodeFs, dir, []);
    const policy = await policyFromSpool(nodeFs, dir);
    assert.equal(policy.anchors.length, 0);
    // every authorize fails closed, even with a syntactically valid cap
    await assert.rejects(
      () => policy.authorize("sync-delta", "anything", peer(3), "notes"),
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("multi-anchor policy authorizes both owners", async () => {
  const ownerA = await Identity.fromPrivateKey(
    Uint8Array.from({ length: 64 }, (_, i) => (200 + i) & 0xff),
  );
  const ownerB = await Identity.fromPrivateKey(
    Uint8Array.from({ length: 64 }, (_, i) => (150 + i) & 0xff),
  );
  const hashA = await ownerHashFromPublicKey(await ownerA.getPublicKey());
  const hashB = await ownerHashFromPublicKey(await ownerB.getPublicKey());
  const [pubA, pubB] = await Promise.all([ownerA.getPublicKey(), ownerB.getPublicKey()]);
  const policy = new SharePolicy(
    [hashA, hashB],
    SALT,
    new Map([
      [hashA, pubA],
      [hashB, pubB],
    ]),
  );
  const sender = peer(3);
  const authorityA = new ShareAuthority("notes", ownerA, SALT);
  const authorityB = new ShareAuthority("notes", ownerB, SALT);
  await policy.authorize(
    "sync-delta",
    await authorityA.mint(RELATION_WRITE, sender),
    sender,
    "notes",
  );
  await policy.authorize(
    "sync-delta",
    await authorityB.mint(RELATION_WRITE, sender),
    sender,
    "notes",
  );
});

test("delivered lxm job surfaces the unsealed paper", async () => {
  const dir = await tempDir();
  try {
    const spoolDir = join(dir, "spool");
    const spool = new Spool(spoolDir);
    const owner = await Identity.fromPrivateKey(
      Uint8Array.from({ length: 64 }, (_, i) => (200 + i) & 0xff),
    );
    const ownerHash = await ownerHashFromPublicKey(await owner.getPublicKey());
    const policy = new SharePolicy(ownerHash, SALT, await owner.getPublicKey());
    const authority = new ShareAuthority("notes", owner, SALT);
    // cmd=lxm with an execute grant for the sender
    const handlers = {
      lxm: (await import("../src/commands/lxm.js")).buildLxmHandler(
        policy,
        owner,
      ),
    };
    const dispatcher = new Dispatcher(spool, policy, handlers, NOW);
    const token = await authority.mint(RELATION_WRITE, peer(4));
    const payload = await sealPolicyPayload(owner, owner, [token], {
      timestamp: 1700000000.0,
    });
    const senderHash = await ownerHashFromPublicKey(await owner.getPublicKey());
    await spool.receive(
      new Envelope(
        {
          v: "1",
          id: "019a4f12",
          grade: "G",
          src: Array.from(senderHash).map((b) => b.toString(16).padStart(2, "0")).join(""),
          dst: "8f3a1c9b2e4d7011aabbccddeeff0011",
          created: String(NOW),
          ttl: "3628800",
          cmd: "lxm",
          args: "",
          cap: await authority.mintCommand("lxm", senderHash),
        },
        payload,
      ).serialize(),
    );
    const receipts = await dispatcher.processRx({ bearer: "sneakernet", now: NOW, senderHash });
    assert.equal(receipts[0].status, "delivered", JSON.stringify(receipts[0]));
    assert.equal(receipts[0].paper.title, "dacar/sync/delta");
    assert.equal(
      receipts[0].paper.source,
      Array.from(senderHash)
        .map((b) => b.toString(16).padStart(2, "0"))
        .join(""),
    );
    assert.ok(receipts[0].paper.content.length > 0);
    // the delta also merged into the dispatcher's own policy
    assert.ok(policy.state);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
