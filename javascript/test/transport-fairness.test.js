// Drain fairness — the grade-A budget keeps grade-G bulk moving.
// Mirrors python/tests/test_drain_fairness.py: priority-then-FIFO spool
// order let a steady stream of grade-A traffic (periodic manifests)
// starve grade-G bulk indefinitely; the drain caps grade-A sends per
// pass (A_GRADE_BUDGET); flash (0) is exempt. Drives the real
// #drainLocked loop through a fake spool + link.

import assert from "node:assert/strict";
import test from "node:test";

import { Envelope } from "../src/envelope.js";
import { A_GRADE_BUDGET, Transport, transportDestinationHash } from "../src/transport.js";

const NOW = 1795679000;
const IDENTITY = new Uint8Array(16).map((_, i) => 64 + i);
const PEER_IDENTITY = new Uint8Array(16).map((_, i) => 3 + i);
const PEER_DEST = transportDestinationHash(PEER_IDENTITY);
const PEER_DEST_HEX = [...PEER_DEST].map((b) => b.toString(16).padStart(2, "0")).join("");

/** Priority-then-FIFO: filenames start with the grade, so a plain sort
 * over `grade + id` mirrors the spool order. */
class FakeSpool {
  constructor() {
    this.queued = [];
  }

  /** @param {Envelope} envelope */
  async enqueue(envelope) {
    this.queued.push(envelope);
  }

  async purgeExpired() {
    return [];
  }

  /** @param {string} queue */
  async jobs(queue) {
    if (queue !== "tx") return [];
    return this.queued
      .slice()
      .sort((a, b) => (a.fields.grade + a.id).localeCompare(b.fields.grade + b.id))
      .map((envelope) => ({ envelope, path: `${envelope.id}.job` }));
  }

  get fs() {
    return {
      readFile: async (path) => new TextEncoder().encode(`payload-of-${path}`),
      unlink: async (path) => {
        this.queued = this.queued.filter((envelope) => `${envelope.id}.job` !== path);
      },
    };
  }
}

function makeEnvelope(id, grade, payload = "x".repeat(8)) {
  return new Envelope(
    {
      v: "1",
      id,
      grade,
      src: [...IDENTITY].map((b) => b.toString(16).padStart(2, "0")).join(""),
      dst: PEER_DEST_HEX,
      created: String(NOW),
      ttl: "3600",
      cmd: grade === "A" ? "sync-manifest" : "sync-delta",
      args: "share=notes",
      cap: "none",
    },
    new TextEncoder().encode(payload),
  );
}

function makeTransport(spool) {
  const transport = Reflect.construct(Transport, [
    { identityHash: IDENTITY },
    spool,
    null,
    "z",
    null,
    NOW,
  ]);
  transport._requestExec = async () => true;
  transport._sendResource = async () => true;
  return transport;
}

/** @param {FakeSpool} spool @returns {string[]} remaining job ids */
async function remainingIds(spool) {
  return (await spool.jobs("tx")).map(({ envelope }) => envelope.id);
}

test("grade G gets drain time under grade-A pressure", async () => {
  const spool = new FakeSpool();
  for (let index = 0; index < A_GRADE_BUDGET + 10; index++) {
    await spool.enqueue(makeEnvelope(`a${String(index).padStart(7, "0")}`, "A"));
  }
  await spool.enqueue(makeEnvelope("beef0000", "G", "delta payload".repeat(40)));

  const transport = makeTransport(spool);
  await transport.drain({ remoteIdentity: { identityHash: PEER_IDENTITY } });

  const remaining = await remainingIds(spool);
  // the G job went out in the FIRST pass, with the first 32 A jobs
  assert.ok(!remaining.includes("beef0000"));
  // the A pressure waits for later passes
  assert.equal(remaining.length, 10);
});

test("flash grade is never budgeted", async () => {
  const spool = new FakeSpool();
  for (let index = 0; index < A_GRADE_BUDGET + 10; index++) {
    await spool.enqueue(makeEnvelope(`a${String(index).padStart(7, "0")}`, "A"));
  }
  await spool.enqueue(makeEnvelope("f1a50000", "0", "alert"));
  await spool.enqueue(makeEnvelope("f2a50000", "0", "alert2"));

  const transport = makeTransport(spool);
  await transport.drain({ remoteIdentity: { identityHash: PEER_IDENTITY } });

  const remaining = await remainingIds(spool);
  assert.ok(!remaining.includes("f1a50000"));
  assert.ok(!remaining.includes("f2a50000"));
});

test("only accepted small sends count against the budget", async () => {
  const spool = new FakeSpool();
  for (let index = 0; index < A_GRADE_BUDGET; index++) {
    await spool.enqueue(makeEnvelope(`a${String(index).padStart(7, "0")}`, "A"));
  }
  await spool.enqueue(makeEnvelope("beef0000", "G", "delta".repeat(40)));

  const transport = makeTransport(spool);
  // every send is refused: nothing counts, nothing is removed
  transport._requestExec = async () => false;
  await transport.drain({ remoteIdentity: { identityHash: PEER_IDENTITY } });

  const remaining = await remainingIds(spool);
  assert.equal(remaining.length, A_GRADE_BUDGET + 1);
  // a pass with all sends accepted makes progress up to the budget
  transport._requestExec = async () => true;
  await transport.drain({ remoteIdentity: { identityHash: PEER_IDENTITY } });
  const afterRefused = await remainingIds(spool);
  // the G job is gone; the A jobs all drained (exactly the budget size)
  assert.ok(!afterRefused.includes("beef0000"));
});
