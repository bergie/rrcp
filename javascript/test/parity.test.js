import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { parse } from "../src/index.js";
import { sha256Hex } from "../src/sha256.js";
import {
  buildDelta,
  DeltaError,
  DeltaReader,
  DeltaWriter,
  iterDelta,
  validateRelPath,
} from "../src/sync/delta.js";
import {
  compareVectors,
  FileEntry,
  formatVer,
  parseVer,
  ShareIndexError,
  SyncIndex,
  Verdict,
} from "../src/sync/index.js";

const FIXTURES = fileURLToPath(new URL("./fixtures", import.meta.url));

const INDEX_FIXTURE = readFileSync(`${FIXTURES}/share-notes.ndb`, "utf-8");
const DELTA_FIXTURE = readFileSync(`${FIXTURES}/sync-delta.bin`);
const ENVELOPE_FIXTURE = readFileSync(`${FIXTURES}/envelope-delta.rrcp`);

test("parity: share index parses the Python fixture exactly", () => {
  const index = SyncIndex.parse(INDEX_FIXTURE);
  assert.equal(index.share, "notes");
  assert.equal(index.root, "/notes");
  assert.equal(index.node, "tdeck");
  assert.equal(index.seq, 42);
  assert.deepEqual(index.ignore, [".*", "*.tmp", "*.sync-conflict-*"]);
  assert.equal(Object.keys(index.entries).length, 3);
  const anchor = index.entries["gear/anchor-watch.md"];
  assert.equal(
    anchor.sha256,
    "9a1f000000000000000000000000000000000000000000000000000000000000",
  );
  assert.equal(anchor.mtime, 1795679000);
  assert.equal(anchor.size, 1420);
  assert.deepEqual(anchor.ver, { tdeck: 12, lilleoe: 8 });
  assert.equal(anchor.deleted, false);
  // spaces and unicode survive the ndb format byte-exactly
  const zettel = index.entries["My Notes/Zettelkästen ✓.md"];
  assert.equal(
    zettel.sha256,
    "5e5e000000000000000000000000000000000000000000000000000000000000",
  );
  assert.deepEqual(zettel.ver, { tdeck: 1 });
});

test("parity: share index re-serializes byte-identical", () => {
  const index = SyncIndex.parse(INDEX_FIXTURE);
  assert.equal(index.serialize(), INDEX_FIXTURE);
});

test("parity: delta stream parses with exact framing and content", () => {
  const events = [...iterDelta(DELTA_FIXTURE)];
  assert.equal(events.length, 4);
  const [anchor, logbook, zettel, tombstone] = events;
  assert.equal(anchor.type, "file");
  assert.equal(anchor.path, "gear/anchor-watch.md");
  assert.equal(anchor.mtime, 1795679000);
  assert.deepEqual(anchor.ver, { tdeck: 12, lilleoe: 8 });
  // length matches the framing header exactly
  const declaredLength = Number(
    DELTA_FIXTURE.toString().split("\n")[0].split(" ")[2],
  );
  assert.equal(anchor.data.length, declaredLength);
  // content that itself looks like a delta header stays framed by length
  assert.ok(anchor.data.includes("#! rncp-del path=fake.md"));
  // digest cross-checked against the Node crypto oracle
  assert.equal(
    anchor.sha256,
    createHash("sha256").update(anchor.data).digest("hex"),
  );
  assert.equal(logbook.path, "logbook/2026-11-26.md");
  // raw latin-1-ish bytes survive verbatim (no escaping layer)
  assert.ok(
    [...logbook.data].includes(0xd6) && [...logbook.data].includes(0xe9),
  );
  assert.equal(zettel.path, "My Notes/Zettelkästen ✓.md");
  assert.equal(new TextDecoder().decode(zettel.data), "Käyttöä.\n");
  assert.equal(tombstone.type, "deletion");
  assert.equal(tombstone.path, "old draft final.md");
  assert.deepEqual(tombstone.ver, { tdeck: 15, lilleoe: 8 });
});

test("parity: delta stream rebuilds byte-identical", () => {
  const writer = new DeltaWriter();
  for (const event of new DeltaReader(DELTA_FIXTURE).events()) {
    if (event.type === "file") {
      writer.addFile(event.path, event.data, {
        mtime: event.mtime,
        ver: event.ver,
        sha256: event.sha256,
      });
    } else {
      writer.addDeletion(event.path, { mtime: event.mtime, ver: event.ver });
    }
  }
  assert.ok(Buffer.from(writer.getvalue()).equals(DELTA_FIXTURE));
});

test("parity: envelope parses and re-serializes byte-identical", () => {
  const envelope = parse(ENVELOPE_FIXTURE);
  assert.equal(envelope.id, "019a4f12");
  assert.equal(envelope.grade, "G");
  assert.equal(envelope.cmd, "sync-delta");
  assert.deepEqual(envelope.flags, ["custody", "report-del"]);
  assert.equal(envelope.fields.args, "share=notes base_seq=41 new_seq=42");
  assert.ok(envelope.fields.cap.length > 32);
  // payload digest cross-checked against the Node crypto oracle
  const oracle = createHash("sha256").update(envelope.payload).digest("hex");
  assert.equal(envelope.sha256(), oracle);
  assert.equal(envelope.fields.sha256, oracle);
  assert.deepEqual(
    Array.from(parse(envelope.serialize()).payload),
    Array.from(envelope.payload),
  );
  assert.ok(ENVELOPE_FIXTURE.equals(Buffer.from(envelope.serialize())));
});

test("parity: version vector verdicts match the canonical semantics", () => {
  const base = { tdeck: 12, lilleoe: 8 };
  assert.equal(compareVectors(base, { ...base }), Verdict.EQUAL);
  assert.equal(compareVectors({ tdeck: 13, lilleoe: 8 }, base), Verdict.NEWER);
  assert.equal(compareVectors({ tdeck: 12 }, base), Verdict.OLDER);
  assert.equal(compareVectors({ tdeck: 13 }, { lilleoe: 9 }), Verdict.CONFLICT);
});

test("parity: version vector formatting sorts node names", () => {
  assert.equal(formatVer(parseVer("tdeck:12,lilleoe:8")), "lilleoe:8,tdeck:12");
});

test("parity: tombstone entries round-trip through lines", () => {
  const entry = new FileEntry(
    "gone.md",
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    1795679500,
    0,
    { tdeck: 14 },
    true,
  );
  const parsed = FileEntry.fromLine(entry.toLine());
  assert.equal(parsed.deleted, true);
  assert.deepEqual(parsed.ver, { tdeck: 14 });
});

test("parity: buildDelta helper matches DeltaWriter output", () => {
  const stream = buildDelta([
    {
      type: "file",
      path: "a.md",
      data: new TextEncoder().encode("alpha"),
      mtime: 1,
      ver: { a: 1 },
    },
    { type: "deletion", path: "b.md", mtime: 2, ver: { a: 2 } },
  ]);
  const writer = new DeltaWriter();
  writer.addFile("a.md", new TextEncoder().encode("alpha"), {
    mtime: 1,
    ver: { a: 1 },
  });
  writer.addDeletion("b.md", { mtime: 2, ver: { a: 2 } });
  assert.deepEqual(stream, writer.getvalue());
});

test("parity: unsafe paths rejected; spaces and unicode legal", () => {
  const writer = new DeltaWriter();
  for (const path of [
    "/abs.md",
    "../up.md",
    "mid/../dle.md",
    "",
    "a\nb.md",
    "win\\path.md",
  ]) {
    assert.throws(() => validateRelPath(path), DeltaError, path);
    assert.throws(
      () =>
        writer.addFile(path, new Uint8Array(1), { mtime: 0, ver: { a: 1 } }),
      DeltaError,
    );
    assert.throws(
      () => writer.addDeletion(path, { mtime: 0, ver: { a: 1 } }),
      DeltaError,
    );
  }
  // spaces and unicode round-trip exactly (Obsidian-style note names)
  const paths = ["My Notes/2026-11-28 Log.md", "notes/Zettelkästen ✓.md"];
  for (const [i, path] of paths.entries()) {
    writer.addFile(path, new TextEncoder().encode(`content ${i}`), {
      mtime: i,
      ver: { a: i + 1 },
    });
  }
  writer.addDeletion("old draft final.md", { mtime: 9, ver: { a: 9 } });
  const events = [...iterDelta(writer.getvalue())];
  assert.deepEqual(
    events.map((event) => event.path),
    [...paths, "old draft final.md"],
  );
});

test("parity: FileEntry rejects traversal and backslash share paths", () => {
  const digest = "a".repeat(64);
  for (const path of [
    "/etc/passwd",
    "../escape",
    "ok/../bad",
    "",
    "win\\path.md",
    "a\\../../b",
  ]) {
    assert.throws(
      () => new FileEntry(path, digest, 0, 0, { a: 1 }),
      ShareIndexError,
      path,
    );
  }
  // quoted round-trip still works for quote-containing names
  const entry = new FileEntry('weird "quoted".md', digest, 1, 1, { a: 1 });
  assert.equal(FileEntry.fromLine(entry.toLine()).path, entry.path);
});

test("parity: malformed delta mtime values are rejected cleanly", async () => {
  // a non-numeric mtime must be a clean DeltaError, not a NaN that
  // would later corrupt the persisted share index
  const digest = sha256Hex(new Uint8Array([1]));
  const fileHeader =
    `#! rncp-file 1 path=x.md sha256=${digest} mtime=-1 ver=a:1\n`;
  assert.throws(
    () => [...iterDelta(new TextEncoder().encode(fileHeader + "x"))],
    DeltaError,
  );
  assert.throws(
    () =>
      [...iterDelta(new TextEncoder().encode("#! rncp-del path=x.md mtime=1.5 ver=a:1\n"))],
    DeltaError,
  );
});
