import assert from "node:assert/strict";
import { mkdtemp, readFile, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { main as provisionMain } from "../src/cli/rrcp-provision.js";
import { main as enqueueMain } from "../src/cli/rrcp.js";
import { main as daemonMain } from "../src/cli/rrcpd.js";
import { main as gatewayMain } from "../src/cli/rrcp-gateway.js";
import { parseShareConfigText } from "../src/cli/shares.js";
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
  const shares = parseShareConfigText(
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
    /outside a \[share:NAME\] section/,
  );
});
