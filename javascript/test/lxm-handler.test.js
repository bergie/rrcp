// The §9 cmd=lxm dispatcher handler — unseal, title dispatch, merge.
//
// Exercises the full §5 pipeline with the lxm handler allowlisted: Dacar
// authorization of the envelope cap (an execute grant on rrcp:cmd:lxm),
// unsealing with the receiving node's RNS identity, title routing, and
// verify-on-ingest merging of Dacar deltas into the receiver's
// replicated policy state — including LWW revocation arriving after its
// grant, batch semantics, and the fail-closed behaviors.

import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { Identity } from "@reticulum/core";

import {
  RELATION_WRITE,
  ShareAuthority,
  SharePolicy,
  shareObject,
} from "../src/auth.js";
import { buildLxmHandler, sealPolicyPayload } from "../src/commands/lxm.js";
import { Dispatcher } from "../src/dispatcher.js";
import { Envelope } from "../src/envelope.js";
import { Spool } from "../src/spool.js";

const SALT = new Uint8Array(32).map((_, i) => i);
const T0 = 1700000000;

/** Clock minting strictly increasing wall-time HLC bigints. */
function hlcClock() {
  let logical = 0;
  return { now: () => (BigInt(Date.now()) << 16n) | BigInt(logical++) };
}

/** @returns {Promise<Identity>} */
async function makeIdentity(seed) {
  return await Identity.fromPrivateKey(
    new Uint8Array(64).map((_, i) => (seed + i) & 0xff),
  );
}

class Harness {
  /** @returns {Promise<Harness>} */
  static async make() {
    const h = new Harness();
    h.base = await mkdtemp(join(tmpdir(), "rrcp-lxm-"));
    h.spool = new Spool(join(h.base, "spool"));
    h.owner = await makeIdentity(40);
    h.sender = await makeIdentity(50);
    h.receiver = await makeIdentity(60);
    h.grantee = await makeIdentity(70);
    h.authority = new ShareAuthority("policy", h.owner, SALT, hlcClock());
    h.policy = new SharePolicy(
      h.owner.identityHash,
      SALT,
      await h.owner.getPublicKey(),
    );
    h.handlers = {
      lxm: buildLxmHandler(h.policy, h.receiver),
    };
    h.dispatcher = new Dispatcher(h.spool, h.policy, h.handlers, T0 + 60);
    h.cleanup = () => rm(h.base, { recursive: true, force: true });
    return h;
  }

  /**
   * @param {Uint8Array[]|string[]} tokens
   * @param {{ grade?: string, cap?: string, payload?: Uint8Array|string, src?: string }} [overrides]
   */
  async queueJob(tokens, overrides = {}) {
    const cap =
      overrides.cap ??
      (await this.authority.mintCommand("lxm", this.sender.identityHash));
    const payload =
      overrides.payload ??
      (await sealPolicyPayload(this.receiver, this.sender, tokens, {
        timestamp: T0,
      }));
    const envelope = new Envelope(
      {
        v: "1",
        id: "ab12cd34",
        grade: overrides.grade ?? "G",
        src: overrides.src ?? bytesToHex(this.sender.identityHash),
        dst: bytesToHex(this.receiver.identityHash),
        created: String(T0),
        ttl: "3628800",
        cmd: "lxm",
        cap,
      },
      payload instanceof Uint8Array
        ? payload
        : new TextEncoder().encode(payload),
    );
    await this.spool.receive(envelope.serialize());
    return envelope;
  }

  /** @param {string} [bearer] @returns {Promise<any[]>} */
  async drain(bearer = "sneakernet") {
    return await this.dispatcher.processRx({ bearer });
  }
}

/** @param {Uint8Array} bytes @returns {string} */
function bytesToHex(bytes) {
  let hex = "";
  for (const byte of bytes) hex += byte.toString(16).padStart(2, "0");
  return hex;
}

test("a grant delta merges into the policy state", async () => {
  const h = await Harness.make();
  try {
    const token = await h.authority.mint(
      RELATION_WRITE,
      h.grantee.identityHash,
    );
    await h.queueJob([token]);
    const receipts = await h.drain();
    assert.deepEqual(
      receipts.map((r) => r.status),
      ["delivered"],
    );
    assert.equal(
      await h.policy.engine.evaluate(
        shareObject("policy"),
        RELATION_WRITE,
        h.grantee.identityHash,
      ),
      true,
    );
  } finally {
    h.cleanup();
  }
});

test("a revocation arriving after its grant wins (LWW)", async () => {
  const h = await Harness.make();
  try {
    const grant = await h.authority.mint(
      RELATION_WRITE,
      h.grantee.identityHash,
    );
    await h.queueJob([grant]);
    assert.deepEqual(
      (await h.drain()).map((r) => r.status),
      ["delivered"],
    );
    const revoke = await h.authority.revoke(
      RELATION_WRITE,
      h.grantee.identityHash,
    );
    await h.queueJob([revoke], { grade: "0" });
    assert.deepEqual(
      (await h.drain()).map((r) => r.status),
      ["delivered"],
    );
    assert.equal(
      await h.policy.engine.evaluate(
        shareObject("policy"),
        RELATION_WRITE,
        h.grantee.identityHash,
      ),
      false,
    );
  } finally {
    h.cleanup();
  }
});

test("a job without the execute cap is cap-denied", async () => {
  const h = await Harness.make();
  try {
    const token = await h.authority.mint(
      RELATION_WRITE,
      h.grantee.identityHash,
    );
    await h.queueJob([token], { cap: "bogus-token" });
    const receipts = await h.drain();
    assert.deepEqual(
      receipts.map((r) => [r.status, r.reason]),
      [["rejected", "cap-denied"]],
    );
    assert.equal(
      await h.policy.engine.evaluate(
        shareObject("policy"),
        RELATION_WRITE,
        h.grantee.identityHash,
      ),
      false,
    );
  } finally {
    h.cleanup();
  }
});

test("paper sealed for another node fails unseal", async () => {
  const h = await Harness.make();
  try {
    const token = await h.authority.mint(
      RELATION_WRITE,
      h.grantee.identityHash,
    );
    const stranger = await makeIdentity(80);
    const payload = await sealPolicyPayload(stranger, h.sender, [token], {
      timestamp: T0,
    });
    await h.queueJob([token], { payload });
    const receipts = await h.drain();
    assert.deepEqual(
      receipts.map((r) => [r.status, r.reason]),
      [["rejected", "unseal-failed"]],
    );
  } finally {
    h.cleanup();
  }
});

test("unknown titles are title-denied", async () => {
  const h = await Harness.make();
  try {
    const { seal } = await import("../src/paper.js");
    const payload = await seal(h.receiver, h.sender, {
      title: "chat/message",
      content: new TextEncoder().encode("hi"),
      timestamp: T0,
    });
    await h.queueJob(["x"], { payload });
    const receipts = await h.drain();
    assert.deepEqual(
      receipts.map((r) => [r.status, r.reason]),
      [["rejected", "title-denied"]],
    );
  } finally {
    h.cleanup();
  }
});

test("batch applies valid elements individually", async () => {
  const h = await Harness.make();
  try {
    const good = await h.authority.mint(RELATION_WRITE, h.grantee.identityHash);
    const bad = new Uint8Array([0xff, 0xfe, 0xfd]);
    const payload = await sealPolicyPayload(h.receiver, h.sender, [good, bad], {
      timestamp: T0,
    });
    await h.queueJob([good, bad], { payload });
    const receipts = await h.drain();
    assert.deepEqual(
      receipts.map((r) => r.status),
      ["delivered"],
    );
    assert.equal(
      await h.policy.engine.evaluate(
        shareObject("policy"),
        RELATION_WRITE,
        h.grantee.identityHash,
      ),
      true,
    );
  } finally {
    h.cleanup();
  }
});

test("a batch of only invalid elements is rejected", async () => {
  const h = await Harness.make();
  try {
    const elements = [
      new Uint8Array([0xff, 0xfe, 0xfd]),
      new Uint8Array([1, 2, 3, 4]),
    ];
    const payload = await sealPolicyPayload(h.receiver, h.sender, elements, {
      timestamp: T0,
    });
    await h.queueJob(elements, { payload });
    const receipts = await h.drain();
    assert.deepEqual(
      receipts.map((r) => [r.status, r.reason]),
      [["rejected", "batch-empty"]],
    );
  } finally {
    h.cleanup();
  }
});

test("link bearer requires an attested sender (§4.1)", async () => {
  const h = await Harness.make();
  try {
    const token = await h.authority.mint(
      RELATION_WRITE,
      h.grantee.identityHash,
    );
    await h.queueJob([token]);
    const receipts = await h.drain("rns");
    assert.deepEqual(
      receipts.map((r) => [r.status, r.reason]),
      [["rejected", "unauthenticated-sender"]],
    );
  } finally {
    h.cleanup();
  }
});

test("link bearer with an attested sender delivers", async () => {
  const h = await Harness.make();
  try {
    const token = await h.authority.mint(
      RELATION_WRITE,
      h.grantee.identityHash,
    );
    await h.queueJob([token]);
    const receipts = await h.dispatcher.processRx({
      bearer: "rns",
      senderHash: h.sender.identityHash,
    });
    assert.deepEqual(
      receipts.map((r) => r.status),
      ["delivered"],
    );
  } finally {
    h.cleanup();
  }
});

test("an lxm:// URI payload form is accepted", async () => {
  const h = await Harness.make();
  try {
    const token = await h.authority.mint(
      RELATION_WRITE,
      h.grantee.identityHash,
    );
    const delta = (await import("../src/auth.js")).decodeCap(token).toPayload();
    const { seal, sealUri } = await import("../src/paper.js");
    const packet = await seal(h.receiver, h.sender, {
      title: "dacar/sync/delta",
      content: delta,
      timestamp: T0,
    });
    const uriPayload = sealUri(packet);
    await h.queueJob([token], { payload: uriPayload });
    const receipts = await h.drain();
    assert.deepEqual(
      receipts.map((r) => r.status),
      ["delivered"],
    );
    assert.equal(
      await h.policy.engine.evaluate(
        shareObject("policy"),
        RELATION_WRITE,
        h.grantee.identityHash,
      ),
      true,
    );
  } finally {
    h.cleanup();
  }
});
