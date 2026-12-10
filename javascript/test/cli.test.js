import assert from "node:assert/strict";
import { mkdtemp, readFile, readdir, rm, writeFile, mkdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { main as provisionMain } from "../src/cli/rrcp-provision.js";
import { main as enqueueMain } from "../src/cli/rrcp.js";
import { main as daemonMain, buildMounts } from "../src/cli/rrcpd.js";
import { main as gatewayMain } from "../src/cli/rrcp-gateway.js";
import { parseShareConfigText } from "../src/cli/shares.js";
import { Identity } from "@reticulum/core";
import { ShareAuthority } from "../src/auth.js";
import { Spool } from "../src/spool.js";
import { bytesToHex, hexToBytes } from "../src/cli/args.js";
import { parse } from "../src/index.js";

function validArgs(overrides = {}) {
  const args = [
    "--spool", "/tmp/x",
    "--share", "notes",
    "--share-root", "/tmp/y",
    "--node", "n",
    "--identity", "/tmp/i",
    "--owner-key", "/tmp/k",
    "--salt", "00".repeat(32),
  ];
  for (const [flag, value] of Object.entries(overrides)) {
    if (value === null) continue;
    args.push(flag, String(value));
  }
  return args;
}

test("rrcp-provision: creates the node identity and prints both hashes", async () => {
  const base = await mkdtemp(join(tmpdir(), "rrcp-cli-"));
  try {
    const identityPath = join(base, "identity");
    const main = provisionMain;
    const code = await main(["identity", identityPath]);
    assert.equal(code, 0);
    const identityHash = await readFile(identityPath);
    assert.equal(identityHash.length, 64);
  } finally {
    await rm(base, { recursive: true, force: true });
  }
});

test("rrcp-provision: re-running is idempotent (same key file)", async () => {
  const base = await mkdtemp(join(tmpdir(), "rrcp-cli-"));
  try {
    const identityPath = join(base, "identity");
    await provisionMain(["identity", identityPath]);
    const first = await readFile(identityPath);
    await provisionMain(["identity", identityPath]);
    const second = await readFile(identityPath);
    assert.deepEqual(second, first);
  } finally {
    await rm(base, { recursive: true, force: true });
  }
});

test("rrcp-provision: rejects unknown subcommands", async () => {
  const code = await provisionMain(["bogus"]);
  assert.equal(code, 2);
});

test("rrcp: enqueues a command job with a minted cap", async () => {
  const base = await mkdtemp(join(tmpdir(), "rrcp-cli-"));
  try {
    const spool = join(base, "spool");
    const identityPath = join(base, "identity");
    await provisionMain(["identity", identityPath]);
    const code = await enqueueMain([
      "--spool", spool,
      "--identity", identityPath,
      "--owner-key", identityPath, // this node mints its own grants
      "--salt", "00".repeat(32),
      "--peer", "8f3a1c9b2e4d7011aabbccddeeff0011",
      "--cmd", "rss-fetch",
      "--arg", "url=https://example.org/feed.xml",
    ]);
    assert.equal(code, 0);
    const files = await readdir(join(spool, "tx"));
    assert.equal(files.length, 1);
    const envelope = parse(await readFile(join(spool, "tx", files[0])));
    assert.equal(envelope.cmd, "rss-fetch");
    assert.ok(envelope.fields.cap.length > 0);
    assert.ok(envelope.fields.args.includes("url=https://example.org/feed.xml"));
  } finally {
    await rm(base, { recursive: true, force: true });
  }
});

test("rrcp: rejects malformed arguments without queueing", async () => {
  const base = await mkdtemp(join(tmpdir(), "rrcp-cli-"));
  try {
    const identityPath = join(base, "identity");
    await provisionMain(["identity", identityPath]);
    const badPeer = await enqueueMain([
      "--spool", join(base, "s1"),
      "--identity", identityPath,
      "--owner-key", identityPath,
      "--salt", "00".repeat(32),
      "--peer", "nothex",
      "--cmd", "rss-fetch",
    ]);
    assert.equal(badPeer, 2);
    const badGrade = await enqueueMain([
      "--spool", join(base, "s2"),
      "--identity", identityPath,
      "--owner-key", identityPath,
      "--salt", "00".repeat(32),
      "--peer", "8f3a1c9b2e4d7011aabbccddeeff0011",
      "--cmd", "rss-fetch",
      "--grade", "AA",
    ]);
    assert.equal(badGrade, 2);
    const missingShare = await enqueueMain([
      "--spool", join(base, "s3"),
      "--identity", identityPath,
      "--owner-key", identityPath,
      "--salt", "00".repeat(32),
      "--peer", "8f3a1c9b2e4d7011aabbccddeeff0011",
      "--cmd", "sync-delta",
    ]);
    assert.equal(missingShare, 2);
    // nothing was queued anywhere
    for (const dir of ["s1", "s2", "s3"]) {
      await assert.rejects(() => readdir(join(base, dir, "tx")));
    }
  } finally {
    await rm(base, { recursive: true, force: true });
  }
});

test("rrcp: enqueue rejects infrastructure commands", async () => {
  const base = await mkdtemp(join(tmpdir(), "rrcp-cli-"));
  try {
    const identityPath = join(base, "identity");
    await provisionMain(["identity", identityPath]);
    const code = await enqueueMain([
      "--spool", join(base, "s"),
      "--identity", identityPath,
      "--owner-key", identityPath,
      "--salt", "00".repeat(32),
      "--peer", "8f3a1c9b2e4d7011aabbccddeeff0011",
      "--cmd", "rrcp-ccs",
    ]);
    assert.equal(code, 2);
  } finally {
    await rm(base, { recursive: true, force: true });
  }
});

test("rrcpd: rejects invalid args without booting RNS", async () => {
  assert.equal(await daemonMain(["--help"]), 2); // no flags at all
  assert.equal(
    await daemonMain(validArgs({ "--peer": "nothex" })),
    2,
  );
  assert.equal(await daemonMain(validArgs({ "--salt": "zzzz" })), 2);
  assert.equal(
    await daemonMain([
      ...validArgs(),
      "--config", "/tmp/rrcpd.conf",
    ]),
    2,
  );
  assert.equal(
    await daemonMain([
      "--spool", "/tmp/x",
      "--share", "notes",
      "--node", "n",
      "--identity", "/tmp/i",
      "--owner-key", "/tmp/k",
      "--salt", "00".repeat(32),
    ]),
    2,
  );
});

test("rrcpd: rejects both share sources", async () => {
  const code = await daemonMain([...validArgs(), "--config", "/tmp/rrcpd.conf"]);
  assert.equal(code, 2);
});

test("rrcpd: rejects --max-file-bytes with --config", async () => {
  const code = await daemonMain([
    ...validArgs(),
    "--config", "/tmp/rrcpd.conf",
    "--max-file-bytes", "1024",
  ]);
  assert.equal(code, 2);
});

test("rrcp-gateway: rejects invalid args without booting RNS", async () => {
  assert.equal(await gatewayMain([]), 2);
  assert.equal(
    await gatewayMain([
      "--spool", "/tmp/x",
      "--node", "n",
      "--identity", "/tmp/i",
      "--owner-key", "/tmp/k",
      "--salt", "00".repeat(32),
      "--command", "wget",
    ]),
    2,
  );
});

test("share config parser: multi-share sections", async () => {
  const { shares } = parseShareConfigText(
    [
      "[share:notes]",
      "root = ~/notes",
      "",
      "[share:logbook]",
      "root = /var/logbook",
      "peer = 8f3a1c9b2e4d7011aabbccddeeff0011",
      "max_file_bytes = 131072",
      "ignore = .*, *.tmp",
    ].join("\n"),
    "rrcpd.conf",
  );
  assert.deepEqual(Object.keys(shares).sort(), ["logbook", "notes"]);
  assert.equal(shares.notes.root, "~/notes");
  assert.equal(shares.logbook.peer, "8f3a1c9b2e4d7011aabbccddeeff0011");
  assert.equal(shares.logbook.max_file_bytes, "131072");
});

test("share config parser: rejects missing root and bad sections", () => {
  assert.throws(
    () => parseShareConfigText("[share:notes]\npeer = 00", "x.conf"),
    /no root option/,
  );
  assert.throws(() => parseShareConfigText("", "x.conf"), /no \[share:NAME\] sections/);
  assert.throws(
    () => parseShareConfigText("[share:Bad Name]\nroot = /x", "x.conf"),
    /invalid share name/,
  );
  assert.throws(
    () => parseShareConfigText("root = /x", "x.conf"),
    /outside a \[share:NAME\]/,
  );
});

test("share config parser: caps section parses and applies", () => {
  const { shares, globalCaps } = parseShareConfigText(
    [
      "[caps]",
      "read = READA",
      "write = WRITEA",
      "",
      "[share:notes]",
      "root = /notes",
      "",
      "[share:archive]",
      "root = /archive",
      "caps = read=READB",
    ].join("\n"),
    "caps.conf",
  );
  assert.deepEqual(globalCaps, { read: "READA", write: "WRITEA" });
  // per-share caps override only the relations they name
  assert.deepEqual(shares.notes.caps, {});
  assert.deepEqual(shares.archive.caps, { read: "READB" });
});

test("share config parser: rejects malformed caps", () => {
  // empty global token
  assert.throws(
    () => parseShareConfigText("[caps]\nread = \n\n[share:notes]\nroot = /a", "x.conf"),
    /is empty/,
  );
  // unknown relation in the global section (a typo must fail loudly)
  assert.throws(
    () => parseShareConfigText("[caps]\nreaad = T\n\n[share:notes]\nroot = /a", "x.conf"),
    /unknown relation/,
  );
  // malformed per-share entry
  assert.throws(
    () => parseShareConfigText("[share:notes]\nroot = /a\ncaps = readNOTOKEN", "x.conf"),
    /relation=TOKEN/,
  );
  // unknown per-share relation
  assert.throws(
    () => parseShareConfigText("[share:notes]\nroot = /a\ncaps = reaad=T", "x.conf"),
    /unknown relation/,
  );
  // repeated per-share relation
  assert.throws(
    () => parseShareConfigText("[share:notes]\nroot = /a\ncaps = read=A read=B", "x.conf"),
    /repeats relation/,
  );
});

test("share config caps merge with CLI precedence", async () => {
  const base = await mkdtemp(join(tmpdir(), "rrcp-caps-"));
  try {
    const SALT = Uint8Array.from({ length: 32 }, (_, i) => i);
    const owner = await Identity.fromPrivateKey(
      Uint8Array.from({ length: 64 }, (_, i) => (10 + i) & 0xff),
    );
    const node = await Identity.fromPrivateKey(
      Uint8Array.from({ length: 64 }, (_, i) => (20 + i) & 0xff),
    );
    const nodeHash = node.identityHash;
    const notesAuthority = new ShareAuthority("notes", owner, SALT);
    const booksAuthority = new ShareAuthority("books", owner, SALT);
    await mkdir(join(base, "notes"), { recursive: true });
    await mkdir(join(base, "books"), { recursive: true });
    const configPath = join(base, "caps.conf");
    const globalRead = await notesAuthority.mintGrant("rrcp:sync:*", "read", nodeHash);
    await writeFile(
      configPath,
      [
        "[caps]",
        `read = ${globalRead}`,
        "",
        "[share:notes]",
        `root = ${join(base, "notes")}`,
        "",
        "[share:books]",
        `root = ${join(base, "books")}`,
        `caps = write=${await booksAuthority.mint("write", nodeHash)}`,
      ].join("\n"),
    );
    const options = {
      config: configPath,
      node: "tdeck",
      salt: bytesToHex(SALT),
      "owner-public-key": bytesToHex(await owner.getPublicKey()),
    };
    const spool = new Spool(join(base, "spool"));
    // notes: only the global read cap — write minting fails
    const mounts = await buildMounts(options, spool, nodeHash, []);
    assert.equal(await mounts.notes.authority.mint("read"), globalRead);
    await assert.rejects(() => mounts.notes.authority.mint("write"));
    // books: global read + the per-share write cap both apply
    await mounts.books.authority.mint("read");
    await mounts.books.authority.mint("write");
    // a CLI token overrides the config for its relation
    const mounts2 = await buildMounts(options, spool, nodeHash, [
      `notes/write=${await notesAuthority.mint("write", nodeHash)}`,
    ]);
    await mounts2.notes.authority.mint("write");
  } finally {
    await rm(base, { recursive: true, force: true });
  }
});
