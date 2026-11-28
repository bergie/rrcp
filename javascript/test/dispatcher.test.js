import assert from "node:assert/strict";
import { mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { Identity } from "@reticulum/core";

import { RELATION_WRITE, ShareAuthority, SharePolicy } from "../src/auth.js";
import { ArgumentError, Dispatcher, parseArgs } from "../src/dispatcher.js";
import { Envelope } from "../src/envelope.js";
import { Spool } from "../src/spool.js";

const SALT = new Uint8Array(32).map((_, i) => i);
const NOW = 1795680000;

/** @param {number} seed @returns {string} hex identity-hash-like value */
function peerHex(seed) {
  let hex = "";
  for (let i = 0; i < 16; i++)
    hex += ((seed + i) & 0xff).toString(16).padStart(2, "0");
  return hex;
}

function peerBytes(hex) {
  const bytes = new Uint8Array(16);
  for (let i = 0; i < 16; i++)
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return bytes;
}

class Harness {
  /** @returns {Promise<Harness>} */
  static async make() {
    const h = new Harness();
    h.base = await mkdtemp(join(tmpdir(), "rrcp-disp-"));
    h.spool = new Spool(join(h.base, "spool"));
    const identity = await Identity.fromPrivateKey(
      new Uint8Array(64).map((_, i) => (200 + i) & 0xff),
    );
    h.peer = peerHex(3);
    h.authority = new ShareAuthority(
      "notes",
      identity,
      identity.identityHash,
      SALT,
      hlcClock(),
    );
    h.policy = new SharePolicy(
      identity.identityHash,
      SALT,
      await identity.getPublicKey(),
    );
    h.handled = [];
    h.handlers = {
      "sync-delta": (envelope, args) => h.handled.push([envelope, args]),
    };
    h.dispatcher = new Dispatcher(h.spool, h.policy, h.handlers, NOW);
    h.cleanup = () => rm(h.base, { recursive: true, force: true });
    return h;
  }

  /**
   * @param {Partial<Record<string, string>>} [overrides]
   * @param {Uint8Array} [payload]
   */
  makeEnvelope(
    overrides = {},
    payload = new TextEncoder().encode("delta-bytes"),
  ) {
    const fields = {
      v: "1",
      id: "019a4f12",
      grade: "G",
      src: this.peer,
      dst: "8f3a1c9b2e4d7011aabbccddeeff0011",
      created: "1795679520",
      ttl: "3628800",
      cmd: "sync-delta",
      args: "share=notes",
      cap: "",
      ...overrides,
    };
    return new Envelope(fields, payload);
  }

  /**
   * @param {Envelope} envelope
   * @returns {Promise<Envelope>}
   */
  async receive(envelope) {
    return this.spool.receive(envelope.serialize());
  }
}

/** Clock minting strictly increasing wall-time HLC bigints. */
function hlcClock() {
  let logical = 0;
  return { now: () => (BigInt(Date.now()) << 16n) | BigInt(logical++) };
}

test("parseArgs parses and rejects", () => {
  assert.deepEqual(parseArgs("share=notes base_seq=41"), {
    share: "notes",
    base_seq: "41",
  });
  assert.deepEqual(parseArgs(""), {});
  assert.throws(() => parseArgs("nobreak"), ArgumentError);
  assert.throws(() => parseArgs("a=1 a=2"), ArgumentError);
});

test("delivered jobs run the handler and commit seen markers", async () => {
  const h = await Harness.make();
  try {
    const cap = await h.authority.mint(RELATION_WRITE, peerBytes(h.peer));
    const envelope = await h.receive(h.makeEnvelope({ cap }));
    const receipts = await h.dispatcher.processRx({ senderHash: peerBytes(h.peer) });
    assert.equal(receipts[0].status, "delivered");
    assert.equal(h.handled.length, 1);
    assert.deepEqual(h.handled[0][1], { share: "notes" });
    // replay marker committed: full-envelope digest form
    const { sha256Hex } = await import("../src/sha256.js");
    assert.equal(await h.spool.hasSeen(sha256Hex(envelope.serialize())), true);
    assert.equal((await h.spool.jobs("rx")).length, 0);
  } finally {
    await h.cleanup();
  }
});

test("byte-identical retransmissions are dropped as duplicates", async () => {
  const h = await Harness.make();
  try {
    const cap = await h.authority.mint(RELATION_WRITE, peerBytes(h.peer));
    const wire = h.makeEnvelope({ cap }).serialize();
    await h.spool.receive(wire);
    await h.dispatcher.processRx({ senderHash: peerBytes(h.peer) });
    await h.spool.receive(wire);
    const receipts = await h.dispatcher.processRx({ senderHash: peerBytes(h.peer) });
    assert.equal(receipts[0].status, "duplicate");
    assert.equal(h.handled.length, 1);
  } finally {
    await h.cleanup();
  }
});

test("a new job with an identical payload is reprocessed", async () => {
  const h = await Harness.make();
  try {
    const cap = await h.authority.mint(RELATION_WRITE, peerBytes(h.peer));
    await h.receive(h.makeEnvelope({ cap }));
    await h.dispatcher.processRx({ senderHash: peerBytes(h.peer) });
    await h.receive(h.makeEnvelope({ id: "019a4f13", cap }));
    const receipts = await h.dispatcher.processRx({ senderHash: peerBytes(h.peer) });
    assert.equal(receipts[0].status, "delivered");
    assert.equal(h.handled.length, 2);
  } finally {
    await h.cleanup();
  }
});

test("expired jobs die with REPORT_DELETION receipts", async () => {
  const h = await Harness.make();
  try {
    const cap = await h.authority.mint(RELATION_WRITE, peerBytes(h.peer));
    await h.receive(
      h.makeEnvelope({
        created: "1795000000",
        ttl: "10",
        flags: "report-del",
        cap,
      }),
    );
    const receipts = await h.dispatcher.processRx({ senderHash: peerBytes(h.peer) });
    assert.equal(receipts[0].status, "expired");
    assert.equal(receipts[0].reportDeletion, true);
    assert.equal(h.handled.length, 0);
  } finally {
    await h.cleanup();
  }
});

test("unauthorized caps reject as cap-denied", async () => {
  const h = await Harness.make();
  try {
    const stranger = peerHex(9);
    // garbage token, valid envelope
    await h.receive(h.makeEnvelope({ cap: "aGVsbG8=" }));
    let receipts = await h.dispatcher.processRx({ senderHash: peerBytes(h.peer) });
    assert.equal(receipts[0].status, "rejected");
    assert.equal(receipts[0].reason, "cap-denied");
    // token granted to a different peer than the claimed sender
    await h.receive(
      h.makeEnvelope({
        cap: await h.authority.mint(RELATION_WRITE, peerBytes(stranger)),
      }),
    );
    receipts = await h.dispatcher.processRx({ senderHash: peerBytes(h.peer) });
    assert.equal(receipts[0].reason, "cap-denied");
    // read cap cannot drive a write command
    await h.receive(
      h.makeEnvelope({
        cap: await h.authority.mint("read", peerBytes(h.peer)),
      }),
    );
    receipts = await h.dispatcher.processRx({ senderHash: peerBytes(h.peer) });
    assert.equal(receipts[0].reason, "cap-denied");
    assert.equal(h.handled.length, 0);
  } finally {
    await h.cleanup();
  }
});

test("unknown commands, missing share, and malformed args reject", async () => {
  const h = await Harness.make();
  try {
    const cap = await h.authority.mint(RELATION_WRITE, peerBytes(h.peer));
    // a command name outside the token charset is malformed outright
    await assert.rejects(() =>
      h.receive(h.makeEnvelope({ cmd: "rm -rf", args: "", cap })),
    );
    await h.receive(h.makeEnvelope({ cmd: "rmdir", args: "", cap }));
    let receipts = await h.dispatcher.processRx({ senderHash: peerBytes(h.peer) });
    assert.equal(receipts[0].reason, "unknown-cmd");

    await h.receive(h.makeEnvelope({ args: "", cap }));
    receipts = await h.dispatcher.processRx({ senderHash: peerBytes(h.peer) });
    assert.equal(receipts[0].reason, "malformed-args");

    await h.receive(h.makeEnvelope({ args: "share=notes broken", cap }));
    receipts = await h.dispatcher.processRx({ senderHash: peerBytes(h.peer) });
    assert.equal(receipts[0].reason, "malformed-args");
  } finally {
    await h.cleanup();
  }
});

test("handler failures are contained and not committed as seen", async () => {
  const h = await Harness.make();
  try {
    h.dispatcher.handlers["sync-delta"] = () => {
      throw new Error("boom");
    };
    const cap = await h.authority.mint(RELATION_WRITE, peerBytes(h.peer));
    const envelope = await h.receive(h.makeEnvelope({ cap }));
    const receipts = await h.dispatcher.processRx({ senderHash: peerBytes(h.peer) });
    assert.equal(receipts[0].reason, "handler-error");
    assert.equal(await h.spool.hasSeen(envelope.sha256()), false);
    assert.equal((await h.spool.jobs("rx")).length, 0);
  } finally {
    await h.cleanup();
  }
});

test("non-share commands skip authorization", async () => {
  const h = await Harness.make();
  try {
    const calls = [];
    h.dispatcher.handlers["rrcp-ccs"] = (envelope) => calls.push(envelope);
    // envelope must still carry a syntactically present cap (§3.1), but
    // non-share commands never decode or evaluate it
    await h.receive(
      h.makeEnvelope({ cmd: "rrcp-ccs", args: "", cap: "aGVsbG8=" }),
    );
    const receipts = await h.dispatcher.processRx({ senderHash: peerBytes(h.peer) });
    assert.equal(receipts[0].status, "delivered");
    assert.equal(calls.length, 1);
  } finally {
    await h.cleanup();
  }
});

test("xferlog records the full accounting line", async () => {
  const h = await Harness.make();
  try {
    const cap = await h.authority.mint(RELATION_WRITE, peerBytes(h.peer));
    await h.receive(h.makeEnvelope({ cap }));
    await h.dispatcher.processRx({ bearer: "tcp", senderHash: peerBytes(h.peer) });
    const log = await readFile(join(h.spool.root, "state", "xferlog"), "utf-8");
    const fields = log.trim().split("\n")[0].split(" ");
    assert.equal(fields.length, 8);
    assert.equal(fields[0], String(NOW));
    assert.equal(fields[1], h.peer);
    assert.equal(Number(fields[2]) > 0, true);
    assert.equal(fields[4], "tcp");
    assert.equal(fields[5], "G");
    assert.equal(fields[6], "sync-delta");
    assert.equal(fields[7], "delivered");
  } finally {
    await h.cleanup();
  }
});

test("malformed rx/ files are consumed and reported", async () => {
  const h = await Harness.make();
  try {
    await h.spool.ready;
    await writeFile(
      join(h.spool.root, "rx", "garbage-00000000.rrcp"),
      Buffer.from("junk\n\n"),
    );
    const receipts = await h.dispatcher.processRx({ senderHash: peerBytes(h.peer) });
    assert.equal(receipts[0].status, "rejected");
    assert.equal(receipts[0].reason, "malformed-envelope");
    assert.equal((await readdir(join(h.spool.root, "rx"))).length, 0);
    const log = await readFile(join(h.spool.root, "state", "xferlog"), "utf-8");
    assert.ok(log.includes("rejected:malformed-envelope"));
  } finally {
    await h.cleanup();
  }
});

test("unattested link senders are rejected, sneakernet falls back to src", async () => {
  const h = await Harness.make();
  try {
    // over a link-based bearer the sender must be attested by the
    // convergence layer; a job whose src merely claims an authorized
    // identity must never authorize (caps are bearer tokens)
    const cap = await h.authority.mint(RELATION_WRITE, peerBytes(h.peer));
    const envelope = h.makeEnvelope({ cap });
    await h.receive(envelope);
    const receipts = await h.dispatcher.processRx({ bearer: "tcp" });
    assert.equal(receipts[0].status, "rejected");
    assert.equal(receipts[0].reason, "unauthenticated-sender");
    assert.equal(h.handled.length, 0);

    // physical-media bearers vouch for delivery integrity, so the
    // envelope's src is an acceptable authorization identity there
    await h.receive(envelope); // rejected jobs are consumed; re-deliver
    const sneakernetReceipts = await h.dispatcher.processRx({
      bearer: "sneakernet",
    });
    assert.equal(sneakernetReceipts[0].status, "delivered");
    assert.equal(h.handled.length, 1);
  } finally {
    await h.cleanup();
  }
});

test("oversized rx/ files are consumed without reading", async () => {
  // files can land in rx/ past the ingest bound only via a lenient
  // sneakernet drop; they are consumed un-read rather than loaded
  const h = await Harness.make();
  try {
    await h.spool.ready;
    await writeFile(
      join(h.spool.root, "rx", "big-00000000.rrcp"),
      Buffer.alloc(17 * 1024 * 1024),
    );
    const receipts = await h.dispatcher.processRx({
      senderHash: peerBytes(h.peer),
    });
    assert.equal(receipts[0].status, "rejected");
    assert.equal(receipts[0].reason, "oversized-envelope");
    assert.equal((await readdir(join(h.spool.root, "rx"))).length, 0);
  } finally {
    await h.cleanup();
  }
});
