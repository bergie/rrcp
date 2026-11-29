import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, utimes } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { Identity } from "@reticulum/core";

const DECODER = new TextDecoder();
const ENCODER = new TextEncoder();

/** @param {Uint8Array} bytes @returns {string} */
function text(bytes) {
  return DECODER.decode(bytes);
}

/** @param {string} s @returns {Uint8Array} */
function encoded(s) {
  return ENCODER.encode(s);
}

import {
  buildRecord,
  buildReport,
  ccsPayload,
  Dispatcher,
  Envelope,
  emitAcknowledgements,
  INFRASTRUCTURE_CAP,
  parse,
  parseCcs,
  Receipt,
  SharePolicy,
  Spool,
} from "../src/index.js";

const SALT = new Uint8Array(32).map((_, i) => i);
const NOW = 1795680000;

/** @param {number} seed @returns {Uint8Array} */
function bytes(seed, n = 16) {
  return new Uint8Array(n).map((_, i) => (seed + i) & 0xff);
}

/** @param {number} seed @returns {string} hex identity-hash-like value */
function hex(seed) {
  return [...bytes(seed)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** @param {number} seed @returns {Promise<Identity>} */
function makeIdentity(seed) {
  return Identity.fromPrivateKey(new Uint8Array(64).map((_, i) => (seed + i) & 0xff));
}

/** @param {Record<string, any>} [overrides] @returns {Envelope} */
function makeReceiptEnvelope(overrides = {}) {
  const fields = {
    v: "1",
    id: "019a4f12",
    grade: "G",
    src: hex(3),
    dst: "8f3a1c9b2e4d7011aabbccddeeff0011",
    created: "1795679520",
    ttl: "3628800",
    cmd: "sync-delta",
    cap: "none",
  };
  Object.assign(fields, overrides);
  return new Envelope(fields, new Uint8Array(0));
}

/**
 * @param {string} jobId
 * @param {string} src
 * @param {string} status
 * @param {{ cmd?: string, reason?: string, custody?: boolean, reportDeliv?: boolean, reportDel?: boolean, senderDestinationHash?: Uint8Array|null }} [options]
 * @returns {Receipt}
 */
function receipt(jobId, src, status, options = {}) {
  const envelope = makeReceiptEnvelope({
    id: jobId,
    src,
    cmd: options.cmd ?? "sync-delta",
  });
  const flags = [];
  if (options.custody !== false) flags.push("custody");
  if (options.reportDeliv) flags.push("report-deliv");
  if (options.reportDel) flags.push("report-del");
  if (flags.length) envelope.fields.flags = flags.join(",");
  return new Receipt(envelope, status, {
    reason: options.reason,
    senderDestinationHash: options.senderDestinationHash ?? null,
  });
}

/** @returns {Promise<{ spool: Spool, cleanup: () => Promise<void> }>} */
async function makeSpool() {
  const base = await mkdtemp(join(tmpdir(), "rrcp-custody-"));
  const spool = new Spool(join(base, "spool"));
  await spool.ready;
  return { spool, cleanup: () => rm(base, { recursive: true, force: true }) };
}

test("ccs payload: accepted and rejected lines", () => {
  const payload = ccsPayload(
    ["019a4f12", "019a4f13"],
    [["019a4f14", "cap-denied"]],
  );
  assert.equal(text(payload), "accepted=019a4f12,019a4f13\nrejected=019a4f14:cap-denied\n");
});

test("ccs payload: accepted only", () => {
  assert.equal(text(ccsPayload(["019a4f12"], [])), "accepted=019a4f12\n");
});

test("ccs payload: empty record has no lines", () => {
  assert.deepEqual(ccsPayload([], []), new Uint8Array(0));
});

test("ccs parse round trip", () => {
  const parsed = parseCcs(
    ccsPayload(["019a4f12"], [["019a4f14", "cap-denied"]]),
  );
  assert.deepEqual(parsed.accepted, ["019a4f12"]);
  assert.deepEqual(parsed.rejected, [["019a4f14", "cap-denied"]]);
});

test("ccs parse skips malformed entries", () => {
  const payload = new TextEncoder().encode(
    "accepted=x\nrejected=nocolon,019a4f14:expired\n",
  );
  const parsed = parseCcs(payload);
  assert.deepEqual(parsed.accepted, []);
  assert.deepEqual(parsed.rejected, [["019a4f14", "expired"]]);
});

test("emission: custody delivered becomes accepted CCS", async () => {
  const { spool, cleanup } = await makeSpool();
  try {
    const envelopes = await emitAcknowledgements(
      spool,
      [receipt("019a4f12", hex(3), "delivered", { senderDestinationHash: bytes(4) })],
      bytes(101),
      { now: NOW },
    );
    assert.equal(envelopes.length, 1);
    const envelope = envelopes[0];
    assert.equal(envelope.cmd, "rrcp-ccs");
    assert.equal(envelope.grade, "0");
    assert.equal(envelope.fields.dst, hex(4));
    assert.equal(text(envelope.payload), "accepted=019a4f12\n");
    assert.equal(envelope.fields.cap, INFRASTRUCTURE_CAP);
  } finally {
    await cleanup();
  }
});

test("emission: rejections listed with reason", async () => {
  const { spool, cleanup } = await makeSpool();
  try {
    await emitAcknowledgements(
      spool,
      [
        receipt("019a4f12", hex(3), "delivered", { senderDestinationHash: bytes(4) }),
        receipt("019a4f13", hex(3), "rejected", {
          reason: "cap-denied",
          senderDestinationHash: bytes(4),
        }),
      ],
      bytes(101),
      { now: NOW },
    );
    const [{ envelope }] = await spool.jobs("tx");
    assert.equal(text(envelope.payload), "accepted=019a4f12\nrejected=019a4f13:cap-denied\n");
  } finally {
    await cleanup();
  }
});

test("emission: one CCS per sender", async () => {
  const { spool, cleanup } = await makeSpool();
  try {
    await emitAcknowledgements(
      spool,
      [
        receipt("019a4f12", hex(3), "delivered", { senderDestinationHash: bytes(3) }),
        receipt("019a4f13", hex(3), "delivered", { senderDestinationHash: bytes(3) }),
        receipt("019a4f14", hex(3), "delivered", { senderDestinationHash: bytes(5) }),
      ],
      bytes(101),
      { now: NOW },
    );
    const jobs = await spool.jobs("tx");
    assert.equal(jobs.length, 2);
    const payloads = new Map(
      jobs.map(({ envelope }) => [envelope.fields.dst, envelope.payload]),
    );
    assert.equal(text(payloads.get(hex(3))), "accepted=019a4f12,019a4f13\n");
    assert.equal(text(payloads.get(hex(5))), "accepted=019a4f14\n");
  } finally {
    await cleanup();
  }
});

test("emission: non-custody jobs get no CCS", async () => {
  const { spool, cleanup } = await makeSpool();
  try {
    await emitAcknowledgements(
      spool,
      [
        receipt("019a4f12", hex(3), "delivered", {
          custody: false,
          senderDestinationHash: bytes(4),
        }),
      ],
      bytes(101),
      { now: NOW },
    );
    assert.equal((await spool.jobs("tx")).length, 0);
  } finally {
    await cleanup();
  }
});

test("emission: infrastructure records never acknowledged", async () => {
  const { spool, cleanup } = await makeSpool();
  try {
    await emitAcknowledgements(
      spool,
      [
        receipt("019a4f12", hex(3), "delivered", {
          cmd: "rrcp-ccs",
          senderDestinationHash: bytes(4),
        }),
      ],
      bytes(101),
      { now: NOW },
    );
    assert.equal((await spool.jobs("tx")).length, 0);
  } finally {
    await cleanup();
  }
});

test("emission: malformed receipts skipped", async () => {
  const { spool, cleanup } = await makeSpool();
  try {
    await emitAcknowledgements(spool, [receipt("garbage-job", "-", "rejected")], bytes(101), {
      now: NOW,
    });
    assert.equal((await spool.jobs("tx")).length, 0);
  } finally {
    await cleanup();
  }
});

test("emission: fallback addresses sender identity", async () => {
  const { spool, cleanup } = await makeSpool();
  try {
    await emitAcknowledgements(spool, [receipt("019a4f12", hex(3), "delivered")], bytes(101), {
      now: NOW,
    });
    const [{ envelope }] = await spool.jobs("tx");
    assert.equal(envelope.fields.dst, hex(3));
  } finally {
    await cleanup();
  }
});

test("emission: report-deliv emits delivery report", async () => {
  const { spool, cleanup } = await makeSpool();
  try {
    await emitAcknowledgements(
      spool,
      [
        receipt("019a4f12", hex(3), "delivered", {
          custody: false,
          reportDeliv: true,
          senderDestinationHash: bytes(4),
        }),
      ],
      bytes(101),
      { now: NOW },
    );
    const [{ envelope }] = await spool.jobs("tx");
    assert.equal(envelope.cmd, "rrcp-report");
    assert.equal(text(envelope.payload), "job=019a4f12 status=delivered\n");
  } finally {
    await cleanup();
  }
});

test("emission: report-del emits deletion report on expiry", async () => {
  const { spool, cleanup } = await makeSpool();
  try {
    await emitAcknowledgements(
      spool,
      [
        receipt("019a4f12", hex(3), "expired", {
          reportDel: true,
          senderDestinationHash: bytes(4),
        }),
      ],
      bytes(101),
      { now: NOW },
    );
    const jobs = await spool.jobs("tx");
    assert.equal(jobs.length, 2); // CCS + report
    const report = jobs.map(({ envelope }) => envelope).find((e) => e.cmd === "rrcp-report");
    assert.equal(text(report.payload), "job=019a4f12 status=expired\n");
  } finally {
    await cleanup();
  }
});

test("emission: expired without report-del still gets CCS", async () => {
  const { spool, cleanup } = await makeSpool();
  try {
    await emitAcknowledgements(
      spool,
      [receipt("019a4f12", hex(3), "expired", { senderDestinationHash: bytes(4) })],
      bytes(101),
      { now: NOW },
    );
    const [{ envelope }] = await spool.jobs("tx");
    assert.equal(envelope.cmd, "rrcp-ccs");
    assert.equal(text(envelope.payload), "rejected=019a4f12:expired\n");
  } finally {
    await cleanup();
  }
});

test("emission: report-deliv not emitted for expired", async () => {
  const { spool, cleanup } = await makeSpool();
  try {
    await emitAcknowledgements(
      spool,
      [
        receipt("019a4f12", hex(3), "expired", {
          custody: false,
          reportDeliv: true,
          senderDestinationHash: bytes(4),
        }),
      ],
      bytes(101),
      { now: NOW },
    );
    assert.equal((await spool.jobs("tx")).length, 0);
  } finally {
    await cleanup();
  }
});

test("build report addresses the original sender", () => {
  const envelope = makeReceiptEnvelope();
  const report = buildReport(envelope, "expired", bytes(101), { now: NOW });
  assert.equal(report.cmd, "rrcp-report");
  assert.equal(report.fields.dst, hex(3));
  assert.equal(text(report.payload), "job=019a4f12 status=expired\n");
  assert.equal(report.fields.created, "1795680000");
});

test("spool clearCustody removes by id", async () => {
  const { spool, cleanup } = await makeSpool();
  try {
    const envelope = makeReceiptEnvelope();
    await spool.enqueue(envelope);
    await spool.toCustody(envelope);
    const removed = await spool.clearCustody(["019a4f12"]);
    assert.deepEqual(removed, ["019a4f12"]);
    assert.equal((await spool.jobs("custody")).length, 0);
  } finally {
    await cleanup();
  }
});

test("spool retryStaleCustody requeues old jobs", async () => {
  const { spool, cleanup } = await makeSpool();
  try {
    const envelope = makeReceiptEnvelope();
    await spool.enqueue(envelope);
    await spool.toCustody(envelope);
    const custodyPath = join(spool.root, "custody", envelope.filename);
    const stale = NOW - 400;
    await utimes(custodyPath, stale, stale);
    const retried = await spool.retryStaleCustody(NOW, 300);
    assert.deepEqual(retried.map((e) => e.id), ["019a4f12"]);
    assert.deepEqual((await spool.jobs("tx")).map((j) => j.envelope.id), ["019a4f12"]);
    assert.equal((await spool.jobs("custody")).length, 1); // custody copy retained
  } finally {
    await cleanup();
  }
});

test("spool retryStaleCustody leaves fresh jobs alone", async () => {
  const { spool, cleanup } = await makeSpool();
  try {
    const envelope = makeReceiptEnvelope();
    await spool.enqueue(envelope);
    await spool.toCustody(envelope);
    assert.deepEqual(await spool.retryStaleCustody(NOW, 300), []);
    assert.equal((await spool.jobs("tx")).length, 0);
  } finally {
    await cleanup();
  }
});

test("custody loop: CCS reconciliation clears custody", async () => {
  const { spool: senderSpool, cleanup: cleanupSender } = await makeSpool();
  const { spool: receiverSpool, cleanup: cleanupReceiver } = await makeSpool();
  try {
    const ownerIdentity = await makeIdentity(200);
    const senderIdentity = hex(101);
    const peerTransportHash = hex(4);
    // the sender holds a custody job toward the peer
    const job = makeReceiptEnvelope({ src: senderIdentity, dst: peerTransportHash });
    await senderSpool.enqueue(job);
    await senderSpool.toCustody(job);

    // the receiver processes the job (cap fails → rejected CCS)
    const received = makeReceiptEnvelope({
      flags: "custody",
      src: senderIdentity,
      args: "share=notes",
    });
    await receiverSpool.receive(received.serialize());
    const policy = new SharePolicy(
      ownerIdentity.identityHash,
      SALT,
      await ownerIdentity.getPublicKey(),
    );
    const dispatcher = new Dispatcher(
      receiverSpool,
      policy,
      { "sync-delta": () => {} },
      NOW,
    );
    const receipts = await dispatcher.processRx({
      senderHash: bytes(3),
      senderDestinationHash: bytes(4),
    });
    await emitAcknowledgements(receiverSpool, receipts, bytes(3), { now: NOW });
    const [ccsJob] = await receiverSpool.jobs("tx");
    const ccs = ccsJob.envelope;
    assert.equal(ccs.cmd, "rrcp-ccs");
    assert.equal(text(ccs.payload), "rejected=019a4f12:cap-denied\n");

    // the sender processes the CCS with the real daemon handler
    const { buildHandlers } = await import("../src/handlers.js");
    const handlers = buildHandlers({}, senderSpool, bytes(101), { now: NOW });
    await senderSpool.receive(ccs.serialize());
    const senderDispatcher = new Dispatcher(senderSpool, policy, handlers, NOW);
    const senderReceipts = await senderDispatcher.processRx({
      senderHash: bytes(3),
      senderDestinationHash: bytes(4),
    });
    assert.deepEqual(senderReceipts.map((r) => r.status), ["delivered"]);
    // custody cleared, nothing left queued
    assert.equal((await senderSpool.jobs("custody")).length, 0);
    assert.equal((await senderSpool.jobs("tx")).length, 0);
  } finally {
    await cleanupSender();
    await cleanupReceiver();
  }
});

test("custody loop: CCS from stranger does not clear custody", async () => {
  const { spool, cleanup } = await makeSpool();
  try {
    const ownerIdentity = await makeIdentity(200);
    const senderIdentity = hex(101);
    const job = makeReceiptEnvelope({ src: senderIdentity, dst: hex(4) });
    await spool.enqueue(job);
    await spool.toCustody(job);

    // a third party's link delivers a CCS claiming acceptance
    const strangerCcs = buildRecord(
      "rrcp-ccs",
      hex(9),
      senderIdentity,
      ccsPayload(["019a4f12"], []),
      NOW - 400,
      604800,
    );
    const { buildHandlers } = await import("../src/handlers.js");
    const handlers = buildHandlers({}, spool, bytes(101), { now: NOW });
    const policy = new SharePolicy(
      ownerIdentity.identityHash,
      SALT,
      await ownerIdentity.getPublicKey(),
    );
    await spool.receive(strangerCcs.serialize());
    const dispatcher = new Dispatcher(spool, policy, handlers, NOW);
    await dispatcher.processRx({
      senderHash: bytes(9),
      senderDestinationHash: bytes(9),
    });
    // the custody job toward the real peer survives
    assert.deepEqual(
      (await spool.jobs("custody")).map((j) => j.envelope.id),
      ["019a4f12"],
    );
  } finally {
    await cleanup();
  }
});

test("custody loop: CCS with mismatched src ignored", async () => {
  const { spool, cleanup } = await makeSpool();
  try {
    const ownerIdentity = await makeIdentity(200);
    const senderIdentity = hex(101);
    const job = makeReceiptEnvelope({ src: senderIdentity, dst: hex(4) });
    await spool.enqueue(job);
    await spool.toCustody(job);
    // the link attests peer A, but the record claims peer B minted it
    const forged = new Envelope(
      {
        v: "1",
        id: "aaaa0001",
        grade: "0",
        src: hex(7),
        dst: senderIdentity,
        created: "1795679600",
        ttl: "604800",
        cmd: "rrcp-ccs",
        cap: "none",
      },
      ccsPayload(["019a4f12"], []),
    );
    const { buildHandlers } = await import("../src/handlers.js");
    const handlers = buildHandlers({}, spool, bytes(101), { now: NOW });
    const policy = new SharePolicy(
      ownerIdentity.identityHash,
      SALT,
      await ownerIdentity.getPublicKey(),
    );
    await spool.receive(forged.serialize());
    const dispatcher = new Dispatcher(spool, policy, handlers, NOW);
    await dispatcher.processRx({
      senderHash: bytes(4),
      senderDestinationHash: bytes(4),
    });
    assert.deepEqual(
      (await spool.jobs("custody")).map((j) => j.envelope.id),
      ["019a4f12"],
    );
  } finally {
    await cleanup();
  }
});

test("parity: committed custody fixtures parse and rebuild byte-exactly", async () => {
  const fixturesDir = new URL("./fixtures/", import.meta.url);
  for (const [name, expectedId] of [
    ["custody-ccs.rrcp", "cc000001"],
    ["custody-report.rrcp", "cc000002"],
  ]) {
    const raw = await readFile(new URL(name, fixturesDir));
    const envelope = parse(raw);
    assert.equal(envelope.id, expectedId);
    assert.equal(envelope.grade, "0");
    assert.equal(envelope.fields.cap, INFRASTRUCTURE_CAP);
    // parsing is deterministic; the committed bytes stay canonical
    assert.equal(text(envelope.serialize()), text(raw));
  }
});
