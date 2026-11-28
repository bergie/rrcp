import assert from "node:assert/strict";
import { mkdtemp, opendir, readFile, rm, stat, utimes } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { Envelope, EnvelopeError, parse, Spool, SpoolError } from "../src/index.js";

/**
 * @param {Record<string, string>} [overrides]
 * @returns {Envelope}
 */
function makeEnvelope(overrides = {}) {
  return new Envelope({
    v: "1",
    id: "019a4f12",
    grade: "G",
    src: "4d12e890aabbccdd1122334455667788",
    dst: "8f3a1c9b2e4d7011aabbccddeeff0011",
    created: "1795679520",
    ttl: "3628800",
    cmd: "sync-delta",
    cap: "dGFrZS1vdmVyLXJldGljdWx1bQ",
    ...overrides,
  });
}

/** @returns {Promise<{ spool: Spool, cleanup: () => Promise<void> }>} */
async function makeSpool() {
  const base = await mkdtemp(join(tmpdir(), "rrcp-test-"));
  const spool = new Spool(join(base, "spool"));
  return { spool, cleanup: () => rm(base, { recursive: true, force: true }) };
}

test("init creates spec directories", async () => {
  const { spool } = await makeSpool();
  await spool.ready;
  for (const name of ["tmp", "tx", "custody", "rx", "seen", "state"]) {
    const s = await stat(join(spool.root, name));
    assert.ok(s.isDirectory(), `missing spool directory: ${name}`);
  }
});

test("enqueue writes filename convention", async () => {
  const { spool, cleanup } = await makeSpool();
  try {
    const path = await spool.enqueue(makeEnvelope());
    assert.equal(path, join(spool.root, "tx", makeEnvelope().filename));
    const queued = parse(await readFile(path));
    assert.equal(queued.id, "019a4f12");
    const tmpDir = await opendir(join(spool.root, "tmp"));
    const staged = await Array.fromAsync(tmpDir);
    assert.equal(staged.length, 0);
  } finally {
    await cleanup();
  }
});

test("enqueue rejects duplicate filename", async () => {
  const { spool } = await makeSpool();
  await spool.enqueue(makeEnvelope());
  await assert.rejects(() => spool.enqueue(makeEnvelope()), SpoolError);
});

test("jobs sort priority then FIFO", async () => {
  const { spool } = await makeSpool();
  const bulk = makeEnvelope({
    grade: "W",
    id: "00000002",
    created: "1795679000",
  });
  const flash = makeEnvelope({
    grade: "0",
    id: "00000003",
    created: "1795679500",
  });
  const first = makeEnvelope({
    grade: "G",
    id: "00000001",
    created: "1795679100",
  });
  const second = makeEnvelope({
    grade: "G",
    id: "00000004",
    created: "1795679400",
  });
  for (const envelope of [bulk, flash, second, first]) {
    await spool.enqueue(envelope);
  }
  const jobs = await spool.jobs();
  assert.deepEqual(
    jobs.map(({ envelope }) => envelope.id),
    ["00000003", "00000001", "00000004", "00000002"],
  );
});

test("purgeExpired removes and returns expired jobs", async () => {
  const { spool } = await makeSpool();
  const expired = makeEnvelope({ id: "0000000a", ttl: "10" });
  const alive = makeEnvelope({ id: "0000000b", ttl: "3628800" });
  await spool.enqueue(expired);
  await spool.enqueue(alive);
  const removed = await spool.purgeExpired(expired.created + 11);
  assert.deepEqual(
    removed.map((envelope) => envelope.id),
    [expired.id],
  );
  const remaining = await spool.jobs();
  assert.deepEqual(
    remaining.map(({ envelope }) => envelope.id),
    [alive.id],
  );
});

test("purge keeps jobs exactly at ttl boundary", async () => {
  const { spool } = await makeSpool();
  const envelope = makeEnvelope({ ttl: "10" });
  await spool.enqueue(envelope);
  await spool.purgeExpired(envelope.created + 10);
  assert.equal((await spool.jobs()).length, 1);
});

test("toCustody moves out of tx", async () => {
  const { spool } = await makeSpool();
  const envelope = makeEnvelope({ flags: "custody" });
  await spool.enqueue(envelope);
  const path = await spool.toCustody(envelope);
  assert.ok(path.startsWith(join(spool.root, "custody")));
  assert.equal((await spool.jobs("tx")).length, 0);
  const custody = await spool.jobs("custody");
  assert.deepEqual(
    custody.map(({ envelope: e }) => e.id),
    [envelope.id],
  );
});

test("toCustody requires queued job", async () => {
  const { spool } = await makeSpool();
  await assert.rejects(() => spool.toCustody(makeEnvelope()), SpoolError);
});

test("retry copies back keeping custody copy", async () => {
  const { spool } = await makeSpool();
  const envelope = makeEnvelope({ flags: "custody" });
  await spool.enqueue(envelope);
  await spool.toCustody(envelope);
  const path = await spool.retryFromCustody(envelope);
  assert.ok(path.startsWith(join(spool.root, "tx")));
  assert.equal((await spool.jobs("custody")).length, 1);
  const tx = await spool.jobs();
  assert.deepEqual(
    tx.map(({ envelope: e }) => e.id),
    [envelope.id],
  );
});

test("retry is noop when already queued", async () => {
  const { spool } = await makeSpool();
  const envelope = makeEnvelope({ flags: "custody" });
  await spool.enqueue(envelope);
  await spool.toCustody(envelope);
  const first = await spool.retryFromCustody(envelope);
  const second = await spool.retryFromCustody(envelope);
  assert.equal(first, second);
  assert.equal((await spool.jobs()).length, 1);
});

test("seen markers are zero byte files", async () => {
  const { spool } = await makeSpool();
  const digest = "a".repeat(64);
  assert.equal(await spool.hasSeen(digest), false);
  const path = await spool.markSeen(digest);
  assert.equal(await spool.hasSeen(digest), true);
  assert.equal((await stat(path)).size, 0);
});

test("alternative src-id marker accepted", async () => {
  const { spool } = await makeSpool();
  const marker = "4d12e890aabbccdd1122334455667788-019a4f12";
  await spool.markSeen(marker);
  assert.equal(await spool.hasSeen(marker), true);
});

test("malformed markers rejected", async () => {
  const { spool } = await makeSpool();
  for (const marker of ["", "zz", "a".repeat(63), "../escape"]) {
    await assert.rejects(() => spool.markSeen(marker), SpoolError, marker);
  }
});

test("receive refuses envelopes past the ingest bound", async () => {
  // §8 resource bounds: hostile oversized envelopes are refused before
  // parsing, and nothing is written to rx/
  const { spool } = await makeSpool();
  await spool.ready;
  const oversized = new Uint8Array(17 * 1024 * 1024);
  await assert.rejects(() => spool.receive(oversized), EnvelopeError);
  const names = [];
  for await (const name of await opendir(join(spool.root, "rx"))) names.push(name);
  assert.deepEqual(names, []);
});

test("pruneSeen removes only stale markers", async () => {
  // §5 GC: replay markers must outlive plausible retransmissions but
  // otherwise grow without bound
  const { spool } = await makeSpool();
  await spool.ready;
  const oldMarker = "b".repeat(64);
  const freshMarker = "c".repeat(64);
  const oldPath = await spool.markSeen(oldMarker);
  await spool.markSeen(freshMarker);
  // backdate the old marker past the horizon
  const stale = new Date((Date.now() - 3628801 * 1000));
  await utimes(oldPath, stale, stale);
  const removed = await spool.pruneSeen(Math.trunc(Date.now() / 1000));
  assert.deepEqual(removed, [oldMarker]);
  assert.equal(await spool.hasSeen(oldMarker), false);
  assert.equal(await spool.hasSeen(freshMarker), true);
});
