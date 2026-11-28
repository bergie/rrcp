import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";

import { Envelope, EnvelopeError, parse } from "../src/envelope.js";

/**
 * @param {Record<string, string>} [overrides]
 * @returns {Record<string, string>}
 */
function makeFields(overrides = {}) {
  return {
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
  };
}

test("roundtrip with binary payload", () => {
  const payload = new Uint8Array([0x00, 0x01, 0x62, 0x69, 0x6e, 0xff]);
  const envelope = new Envelope(makeFields(), payload);
  const parsed = parse(envelope.serialize());
  assert.deepEqual(parsed.fields, makeFields({ sha256: envelope.sha256() }));
  assert.deepEqual(Array.from(parsed.payload), Array.from(payload));
  assert.equal(parsed.sha256(), envelope.sha256());
});

test("empty payload omits sha256", () => {
  const wire = Buffer.from(new Envelope(makeFields()).serialize());
  assert.ok(!wire.includes("sha256="));
  const parsed = parse(wire);
  assert.equal(parsed.payload.length, 0);
  assert.equal(parsed.sha256(), "");
});

test("wire is header blank line payload", () => {
  const wire = Buffer.from(
    new Envelope(makeFields(), Buffer.from("payload")).serialize(),
  );
  const sep = wire.indexOf("\n\n");
  const header = wire.subarray(0, sep);
  assert.ok(header.toString().startsWith("v=1\nid=019a4f12\ngrade=G\n"));
  assert.ok(header.toString().endsWith(`cap=${makeFields().cap}`));
  assert.equal(wire.subarray(sep + 2).toString(), "payload");
});

test("extras preserved after known fields", () => {
  const wire = Buffer.from(
    new Envelope(makeFields(), undefined, { "x-custom": "1" }).serialize(),
  );
  assert.ok(wire.includes("x-custom=1\n\n"));
  const parsed = parse(wire);
  assert.deepEqual(parsed.extras, { "x-custom": "1" });
  // extras serialize after all known fields
  assert.ok(wire.indexOf("x-custom=") > wire.indexOf("cap="));
});

test("args value with equals signs roundtrips", () => {
  const fields = makeFields({ args: "share=notes base_seq=41 new_seq=42" });
  const parsed = parse(new Envelope(fields).serialize());
  assert.equal(parsed.fields.args, fields.args);
});

test("flags roundtrip", () => {
  const parsed = parse(
    new Envelope(makeFields({ flags: "custody,report-del" })).serialize(),
  );
  assert.deepEqual(parsed.flags, ["custody", "report-del"]);
  assert.equal(parsed.hasFlag("custody"), true);
  assert.equal(parsed.hasFlag("report-deliv"), false);
});

test("missing required field rejected", () => {
  for (const key of [
    "v",
    "id",
    "grade",
    "src",
    "dst",
    "created",
    "ttl",
    "cmd",
    "cap",
  ]) {
    const fields = makeFields();
    delete fields[key];
    assert.throws(
      () => parse(new Envelope(fields).serialize()),
      EnvelopeError,
      key,
    );
  }
});

test("unsupported version rejected", () => {
  assert.throws(
    () => parse(new Envelope(makeFields({ v: "2" })).serialize()),
    EnvelopeError,
  );
});

test("invalid grade rejected", () => {
  // ASCII code points between 9 and A are not valid grades.
  assert.throws(
    () => parse(new Envelope(makeFields({ grade: ":" })).serialize()),
    EnvelopeError,
  );
});

test("malformed identifiers rejected", () => {
  assert.throws(
    () => parse(new Envelope(makeFields({ id: "nothex!" })).serialize()),
    EnvelopeError,
  );
  assert.throws(
    () => parse(new Envelope(makeFields({ src: "4d12" })).serialize()),
    EnvelopeError,
  );
  assert.throws(
    () =>
      parse(
        new Envelope(
          makeFields({ dst: "8F3A1C9B2E4D7011AABBCCDDEEFF0011" }),
        ).serialize(),
      ),
    EnvelopeError,
  );
});

test("non-numeric timestamps rejected", () => {
  assert.throws(
    () => parse(new Envelope(makeFields({ created: "yesterday" })).serialize()),
    EnvelopeError,
  );
  assert.throws(
    () => parse(new Envelope(makeFields({ ttl: "-1" })).serialize()),
    EnvelopeError,
  );
});

test("unknown flag rejected", () => {
  assert.throws(
    () =>
      parse(new Envelope(makeFields({ flags: "custody,bogus" })).serialize()),
    EnvelopeError,
  );
});

test("missing, stray, or bad sha256 rejected", () => {
  const envelope = new Envelope(makeFields(), Buffer.from("payload"));
  const wire = Buffer.from(envelope.serialize()).toString();
  assert.throws(
    () => parse(Buffer.from(wire.replaceAll("sha256=", "xsha256="))),
    EnvelopeError,
  );
  assert.throws(
    () =>
      parse(Buffer.from(wire.replaceAll(envelope.sha256(), "0".repeat(64)))),
    EnvelopeError,
  );
  // a stray sha256 on an empty payload cannot come out of serialize()
  // (the payload is authoritative), so craft it directly
  const emptyWire = Buffer.from(new Envelope(makeFields()).serialize());
  const patched = Buffer.concat([
    emptyWire.subarray(0, emptyWire.length - 2),
    Buffer.from(`\nsha256=${"0".repeat(64)}\n\n`),
  ]);
  assert.throws(() => parse(patched), EnvelopeError);
});

test("tampered payload rejected", () => {
  const wire = Buffer.from(
    new Envelope(makeFields(), Buffer.from("payload")).serialize(),
  );
  wire[wire.length - 1] ^= 0xff;
  assert.throws(() => parse(wire), EnvelopeError);
});

test("non-ASCII header value rejected", () => {
  assert.throws(
    () => new Envelope(makeFields({ args: "share=noterlägg" })).serialize(),
    EnvelopeError,
  );
});

test("non-ASCII header bytes rejected", () => {
  assert.throws(
    () => parse(Buffer.from("v=1\n\xff\xfe\n\npayload", "latin1")),
    EnvelopeError,
  );
});

test("malformed header line rejected", () => {
  assert.throws(
    () => parse(Buffer.from("v=1\ngarbage line\n\n")),
    EnvelopeError,
  );
});

test("string input rejected", () => {
  assert.throws(() => parse("v=1\n\n"), EnvelopeError);
});

test("filename follows spool convention", () => {
  const envelope = new Envelope(makeFields());
  assert.equal(
    envelope.filename,
    `G-${(1795679520).toString(16).padStart(8, "0")}-019a4f12.rrcp`,
  );
});

test("expired checks created plus ttl", () => {
  const envelope = new Envelope(makeFields());
  assert.equal(envelope.expired(1795679520 + 3628800), false);
  assert.equal(envelope.expired(1795679520 + 3628801), true);
});

test("spec example header parses", () => {
  const payload = Buffer.from([0x00, 0x01, 0x64, 0x65, 0x6c, 0x74, 0x61]);
  const digest = createHash("sha256").update(payload).digest("hex");
  const wire = Buffer.from(
    `v=1\n` +
      `id=019a4f12\n` +
      `grade=G\n` +
      `src=4d12e890aabbccdd1122334455667788\n` +
      `dst=8f3a1c9b2e4d7011aabbccddeeff0011\n` +
      `created=1795679520\n` +
      `ttl=3628800\n` +
      `flags=custody,report-del\n` +
      `cmd=sync-delta\n` +
      `args=share=notes base_seq=41 new_seq=42\n` +
      `sha256=${digest}\n` +
      `cap=c2VjcmV0\n` +
      `\n`,
  );
  const parsed = parse(Buffer.concat([wire, payload]));
  assert.equal(parsed.grade, "G");
  assert.equal(parsed.cmd, "sync-delta");
  assert.equal(parsed.created, 1795679520);
  assert.equal(parsed.ttl, 3628800);
  assert.deepEqual(parsed.flags, ["custody", "report-del"]);
  assert.deepEqual(parsed.extras, {});
});

test("malformed cmd rejected", () => {
  // command names are lowercase hyphenated tokens: anything else
  // (spaces, slashes, uppercase) is malformed outright, which keeps
  // handler allowlists unambiguous and audit-log fields space-free
  for (const cmd of ["rm -rf", "../escape", "sync_delta", "Sync-Delta", ""]) {
    assert.throws(
      () => parse(new Envelope(makeFields({ cmd })).serialize()),
      EnvelopeError,
      cmd,
    );
  }
  parse(new Envelope(makeFields({ cmd: "rrcp-ccs" })).serialize());
});

test("created bounded to the 8-hex filename range", () => {
  // §2.1 spool filenames carry the timestamp as 8 hex chars; the header
  // itself is decimal, so the bound is 4294967295
  assert.throws(
    () => parse(new Envelope(makeFields({ created: String(0x100000000) })).serialize()),
    EnvelopeError,
  );
  parse(new Envelope(makeFields({ created: String(0xffffffff) })).serialize());
});
