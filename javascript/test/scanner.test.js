import assert from "node:assert/strict";
import {
  mkdir,
  mkdtemp,
  rm,
  symlink,
  utimes,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { nodeFs } from "../src/fs/node.js";
import { SyncIndex } from "../src/sync/index.js";
import { hashFile, isIgnored, ShareScanner } from "../src/sync/scanner.js";

const T0 = 1795679000;
const NOW = T0 + 100;

class Node {
  constructor() {
    this.base = null;
    this.index = null;
    this.scanner = null;
    this.cleanup = () => Promise.resolve();
  }
}

/** @returns {Promise<Node>} */
async function makeNode() {
  const node = new Node();
  node.base = await mkdtemp(join(tmpdir(), "rrcp-scan-"));
  node.index = new SyncIndex("notes", node.base, "tdeck");
  node.scanner = new ShareScanner(node.index, node.base, nodeFs, NOW);
  node.cleanup = () => rm(node.base, { recursive: true, force: true });
  return node;
}

async function write(node, rel, data, mtime = T0) {
  const full = join(node.base, rel);
  await mkdir(join(full, ".."), { recursive: true });
  await writeFile(full, data);
  await utimes(full, mtime, mtime);
  return full;
}

test("new files are versioned once and scans are idempotent", async () => {
  const node = await makeNode();
  try {
    await write(node, "gear/anchor-watch.md", Buffer.from("anchor"));
    const result = await node.scanner.scan();
    assert.deepEqual(
      result.changed.map((entry) => entry.path),
      ["gear/anchor-watch.md"],
    );
    const entry = node.index.entries["gear/anchor-watch.md"];
    assert.deepEqual(entry.ver, { tdeck: 1 });
    assert.equal(
      entry.sha256,
      await hashFile(nodeFs, join(node.base, "gear/anchor-watch.md")),
    );
    const second = await node.scanner.scan();
    assert.equal(second.changed.length, 0);
  } finally {
    await node.cleanup();
  }
});

test("content edit bumps counter; mtime-only change does not", async () => {
  const node = await makeNode();
  try {
    const full = await write(node, "a.md", Buffer.from("one"));
    await node.scanner.scan();
    await write(node, "a.md", Buffer.from("two"), T0 + 10);
    const result = await node.scanner.scan();
    assert.equal(node.index.entries["a.md"].ver.tdeck, 2);
    assert.equal(result.changed.length, 1);
    await utimes(full, T0 + 99, T0 + 99);
    const third = await node.scanner.scan();
    assert.equal(third.changed.length, 0);
    assert.equal(node.index.entries["a.md"].mtime, T0 + 99);
    assert.deepEqual(node.index.entries["a.md"].ver, { tdeck: 2 });
  } finally {
    await node.cleanup();
  }
});

test("deletion tombstones and resurrection", async () => {
  const node = await makeNode();
  try {
    const full = await write(node, "gone.md", Buffer.from("bye"));
    await node.scanner.scan();
    await rm(full);
    const result = await node.scanner.scan();
    const tombstone = node.index.entries["gone.md"];
    assert.equal(tombstone.deleted, true);
    assert.deepEqual(tombstone.ver, { tdeck: 2 });
    assert.deepEqual(result.changed, [tombstone]);
    await write(node, "gone.md", Buffer.from("v2"), T0 + 5);
    await node.scanner.scan();
    const resurrected = node.index.entries["gone.md"];
    assert.equal(resurrected.deleted, false);
    assert.deepEqual(resurrected.ver, { tdeck: 3 });
  } finally {
    await node.cleanup();
  }
});

test("mandatory and configured ignores; directories not descended", async () => {
  const node = await makeNode();
  try {
    for (const rel of [
      ".stfolder/keep",
      ".stversions/old.md",
      ".syncthing.a.tmp",
      ".rrcp-tmp/x",
    ]) {
      await write(node, rel, Buffer.from("x"));
    }
    await write(node, ".hidden.md", Buffer.from("x"));
    await write(node, "scratch.tmp", Buffer.from("x"));
    await write(node, "keep.md", Buffer.from("keep"));
    await node.scanner.scan();
    assert.deepEqual(Object.keys(node.index.entries), ["keep.md"]);
  } finally {
    await node.cleanup();
  }
});

test("oversized files are skipped, not versioned", async () => {
  const node = await makeNode();
  try {
    node.index.maxFileBytes = 4;
    await write(node, "big.md", Buffer.from("123456"));
    await write(node, "ok.md", Buffer.from("ok"));
    const result = await node.scanner.scan();
    assert.deepEqual(result.skipped, ["big.md"]);
    assert.deepEqual(Object.keys(node.index.entries), ["ok.md"]);
  } finally {
    await node.cleanup();
  }
});

test("isIgnored matches basename and relpath", () => {
  assert.equal(isIgnored("x.tmp", ["*.tmp"]), true);
  assert.equal(isIgnored("sub/y.tmp", ["*.tmp"]), true);
  assert.equal(isIgnored("notes.md", ["*.tmp"]), false);
  assert.equal(isIgnored(".syncthing.backup.tmp", []), true);
  assert.equal(isIgnored("normal.md", []), false);
});

test("symlinks are never versioned", async () => {
  // §8: a symlinked file would leak its target into the manifest
  const node = await makeNode();
  try {
    const outside = join(node.base, "..", "outside-target-scanner.md");
    await writeFile(outside, "secret");
    node.cleanup = async () => {
      await rm(node.base, { recursive: true, force: true });
      await rm(outside, { force: true });
    };
    await symlink(outside, join(node.base, "leak.md"));
    await write(node, "normal.md", Buffer.from("normal"));
    const result = await node.scanner.scan();
    assert.ok(!node.index.entries["leak.md"]);
    assert.ok(node.index.entries["normal.md"]);
    assert.deepEqual(
      result.changed.map((entry) => entry.path),
      ["normal.md"],
    );
  } finally {
    await node.cleanup();
  }
});
