import assert from "node:assert/strict";
import {
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rm,
  symlink,
  utimes,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { nodeFs } from "../src/fs/node.js";
import { DeltaError, DeltaWriter } from "../src/sync/delta.js";
import {
  buildManifest,
  conflictName,
  parseManifest,
  SyncEngine,
} from "../src/sync/engine.js";
import { FileEntry, SyncIndex } from "../src/sync/index.js";

const T0 = 1795679000;
const NOW = T0 + 1000;

function _digest(seed) {
  return seed.toString(16).padStart(64, "0");
}

/** @returns {Promise<{ base: string, index: SyncIndex, engine: SyncEngine, cleanup: () => Promise<void> }>} */
async function makeEngine(node) {
  const base = await mkdtemp(join(tmpdir(), `rrcp-eng-${node}-`));
  const index = new SyncIndex("notes", base, node);
  const engine = new SyncEngine(index, base, nodeFs, NOW);
  return {
    base,
    index,
    engine,
    cleanup: () => rm(base, { recursive: true, force: true }),
  };
}

async function write(engine, rel, data, mtime = T0) {
  const full = join(engine.root, rel);
  await mkdir(join(full, ".."), { recursive: true });
  await writeFile(full, data);
  await utimes(full, mtime, mtime);
  return full;
}

async function read(engine, rel) {
  return (await readFile(join(engine.root, rel))).toString();
}

function deltaBytes(path, data, mtime, ver) {
  const writer = new DeltaWriter();
  writer.addFile(path, data, { mtime, ver });
  return writer.getvalue();
}

test("conflict names are Syncthing-compatible and UTC", () => {
  assert.equal(
    conflictName("notes/gear.md", "tdeck", 1795679520),
    "notes/gear.sync-conflict-20261126-075200-tdeck.md",
  );
  assert.equal(
    conflictName("Dockerfile", "oe", 0),
    "Dockerfile.sync-conflict-19700101-000000-oe",
  );
});

test("manifest payload round-trips sorted", () => {
  const entries = [
    new FileEntry("b.md", "1".repeat(64), 2, 2, { a: 1 }),
    new FileEntry("a.md", "2".repeat(64), 1, 1, { a: 2 }),
  ];
  const parsed = parseManifest(buildManifest(entries));
  assert.deepEqual(
    parsed.map((entry) => entry.path),
    ["a.md", "b.md"],
  );
});

test("remote new paths are pulled", async () => {
  const alice = await makeEngine("alice");
  const bob = await makeEngine("bob");
  try {
    await write(bob.engine, "new.md", Buffer.from("from bob"));
    await bob.engine.scan();
    const decision = await alice.engine.receiveManifest(
      bob.engine.manifestPayload(),
    );
    assert.deepEqual(decision.pull, ["new.md"]);
    assert.equal(decision.delta.length, 0);
    assert.deepEqual(decision.conflicts, []);
  } finally {
    await alice.cleanup();
    await bob.cleanup();
  }
});

test("locally newer content is pushed as delta", async () => {
  const alice = await makeEngine("alice");
  const bob = await makeEngine("bob");
  try {
    await write(alice.engine, "mine.md", Buffer.from("alice was here"));
    await alice.engine.scan();
    // bob synced alice's v1 earlier, then edited his own copy on disk
    bob.index.entries["mine.md"] = new FileEntry(
      "mine.md",
      "0".repeat(64),
      T0,
      3,
      {
        alice: 1,
        bob: 1,
      },
    );
    await write(
      bob.engine,
      "mine.md",
      Buffer.from("bob's follow-up edit"),
      T0 + 5,
    );
    await bob.engine.scan();
    const decision = await bob.engine.receiveManifest(
      alice.engine.manifestPayload(),
    );
    assert.deepEqual(decision.pull, []);
    assert.ok(Buffer.from(decision.delta).toString().includes("#! rncp-file"));
    assert.ok(Buffer.from(decision.delta).toString().includes("mine.md"));
  } finally {
    await alice.cleanup();
    await bob.cleanup();
  }
});

test("concurrent edits pull and conflict; same content conflicts without pull", async () => {
  const alice = await makeEngine("alice");
  const bob = await makeEngine("bob");
  try {
    await write(alice.engine, "hot.md", Buffer.from("alice edit"));
    await alice.engine.scan();
    await write(bob.engine, "hot.md", Buffer.from("bob edit"));
    await bob.engine.scan();
    const decision = await bob.engine.receiveManifest(
      alice.engine.manifestPayload(),
    );
    assert.ok(decision.pull.includes("hot.md"));
    assert.ok(decision.conflicts.includes("hot.md"));

    await write(alice.engine, "same.md", Buffer.from("identical"));
    await alice.engine.scan();
    await write(bob.engine, "same.md", Buffer.from("identical"));
    await bob.engine.scan();
    const same = await bob.engine.receiveManifest(
      alice.engine.manifestPayload(),
    );
    assert.ok(same.conflicts.includes("same.md"));
    assert.ok(!same.pull.includes("same.md"));
  } finally {
    await alice.cleanup();
    await bob.cleanup();
  }
});

test("applyDelta writes new files atomically with dirs, adopting verbatim ver", async () => {
  const node = await makeEngine("alice");
  try {
    const payload = deltaBytes(
      "deep/nested/file.md",
      Buffer.from("payload"),
      T0,
      { bob: 1 },
    );
    const result = await node.engine.applyDelta(payload);
    assert.deepEqual(result.written, ["deep/nested/file.md"]);
    assert.equal(await read(node.engine, "deep/nested/file.md"), "payload");
    const entry = node.index.entries["deep/nested/file.md"];
    assert.deepEqual(entry.ver, { bob: 1 });
    // staging dir left empty
    const { readdir } = await import("node:fs/promises");
    assert.equal(
      (await readdir(join(node.engine.root, ".rrcp-tmp"))).length,
      0,
    );
  } finally {
    await node.cleanup();
  }
});

test("conflicting edits preserve the loser; equal-history divergence keeps ours", async () => {
  const node = await makeEngine("tdeck");
  try {
    await write(node.engine, "hot.md", Buffer.from("tdeck edit"));
    await node.engine.scan();
    const payload = deltaBytes("hot.md", Buffer.from("alice edit"), T0, {
      alice: 1,
    });
    const result = await node.engine.applyDelta(payload);
    assert.deepEqual(result.conflicts, [
      ["hot.md", "hot.sync-conflict-20261126-080000-tdeck.md"],
    ]);
    assert.equal(await read(node.engine, "hot.md"), "alice edit");
    assert.deepEqual(node.index.entries["hot.md"].ver, { alice: 1 });
    assert.equal(
      await read(node.engine, "hot.sync-conflict-20261126-080000-tdeck.md"),
      "tdeck edit",
    );

    // identical content with different history: adopt without rewrite
    await write(node.engine, "same.md", Buffer.from("identical"));
    await node.engine.scan();
    const adopt = deltaBytes("same.md", Buffer.from("identical"), T0 + 5, {
      bob: 3,
      tdeck: 1,
    });
    const adoptResult = await node.engine.applyDelta(adopt);
    assert.deepEqual(adoptResult.written, ["same.md"]);
    assert.deepEqual(node.index.entries["same.md"].ver, { bob: 3, tdeck: 1 });

    // equal vectors, divergent content: keep ours
    await write(node.engine, "odd.md", Buffer.from("ours"));
    await node.engine.scan();
    const divergent = deltaBytes("odd.md", Buffer.from("theirs"), T0, {
      tdeck: 1,
    });
    const divergentResult = await node.engine.applyDelta(divergent);
    assert.deepEqual(divergentResult.rejected, ["odd.md"]);
    assert.equal(await read(node.engine, "odd.md"), "ours");
  } finally {
    await node.cleanup();
  }
});

test("strictly newer deletion removes the file; stale deletion never does", async () => {
  const node = await makeEngine("alice");
  try {
    await write(node.engine, "doomed.md", Buffer.from("data"));
    await node.engine.scan();
    const tomb = new DeltaWriter();
    tomb.addDeletion("doomed.md", {
      mtime: T0 + 10,
      ver: { alice: 1, bob: 2 },
    });
    const result = await node.engine.applyDelta(tomb.getvalue());
    assert.deepEqual(result.deleted, ["doomed.md"]);
    await assert.rejects(() => read(node.engine, "doomed.md"));
    assert.equal(node.index.entries["doomed.md"].deleted, true);
    assert.deepEqual(node.index.entries["doomed.md"].ver, { alice: 1, bob: 2 });

    // stale deletion of an existing newer file is ignored
    await write(node.engine, "alive.md", Buffer.from("data"));
    await node.engine.scan();
    const stale = new DeltaWriter();
    stale.addDeletion("alive.md", { mtime: T0 - 100, ver: { bob: 1 } });
    const staleResult = await node.engine.applyDelta(stale.getvalue());
    assert.deepEqual(staleResult.deleted, []);
    assert.deepEqual(staleResult.rejected, ["alive.md"]);
    assert.equal(await read(node.engine, "alive.md"), "data");
  } finally {
    await node.cleanup();
  }
});

test("tombstone resurrection and zombie rejection", async () => {
  const node = await makeEngine("alice");
  try {
    node.index.bumpEntry("back.md", { mtime: T0, deleted: true });
    const payload = deltaBytes("back.md", Buffer.from("alive again"), T0 + 5, {
      bob: 1,
    });
    const result = await node.engine.applyDelta(payload);
    assert.deepEqual(result.written, ["back.md"]);
    assert.equal(node.index.entries["back.md"].deleted, false);

    node.index.bumpEntry("gone.md", { mtime: T0, deleted: true });
    node.index.bumpEntry("gone.md", { mtime: T0 + 50, deleted: true });
    const zombie = deltaBytes("gone.md", Buffer.from("zombie"), T0, {
      alice: 1,
    });
    const zombieResult = await node.engine.applyDelta(zombie);
    assert.deepEqual(zombieResult.rejected, ["gone.md"]);
    assert.equal(node.index.entries["gone.md"].deleted, true);
  } finally {
    await node.cleanup();
  }
});

test("two-engine convergence: manifest, pull, conflict round trip", async () => {
  const alice = await makeEngine("alice");
  const bob = await makeEngine("bob");
  try {
    await write(alice.engine, "shared.md", Buffer.from("v1"));
    await alice.engine.scan();
    const decision = await bob.engine.receiveManifest(
      alice.engine.manifestPayload(),
    );
    await bob.engine.applyDelta(
      await alice.engine.buildPullDelta(decision.pull),
    );
    assert.equal(
      bob.index.entries["shared.md"].sha256,
      alice.index.entries["shared.md"].sha256,
    );

    // concurrent edits: bob conflicts, keeps the loser, adopts alice's version
    await write(alice.engine, "shared.md", Buffer.from("alice v2"), T0 + 10);
    await alice.engine.scan();
    await write(bob.engine, "shared.md", Buffer.from("bob v2"), T0 + 10);
    await bob.engine.scan();
    const decisionB = await bob.engine.receiveManifest(
      alice.engine.manifestPayload(),
    );
    assert.ok(decisionB.conflicts.includes("shared.md"));
    await bob.engine.applyDelta(
      await alice.engine.buildPullDelta(decisionB.pull),
    );
    assert.equal(await read(bob.engine, "shared.md"), "alice v2");
    assert.ok(
      await readFile(
        join(bob.engine.root, "shared.sync-conflict-20261126-080000-bob.md"),
      ),
    );

    // bob's conflict copies are scanner-ignored, so alice stays canonical
    const decisionA = await alice.engine.receiveManifest(
      bob.engine.manifestPayload(),
    );
    assert.deepEqual(decisionA.pull, []);
  } finally {
    await alice.cleanup();
    await bob.cleanup();
  }
});

test("delta writes through symlinked directories are rejected", async () => {
  // §8 symlink containment: an inbound delta must not write through a
  // symlinked directory component to anywhere outside the root
  const node = await makeEngine("alice");
  try {
    const outside = join(node.base, "..", `escape-${node.index.node}`);
    await mkdir(outside, { recursive: true });
    node.cleanup = async () => {
      await rm(node.base, { recursive: true, force: true });
      await rm(outside, { recursive: true, force: true });
    };
    await symlink(outside, join(node.engine.root, "link"));
    const payload = deltaBytes("link/evil.md", Buffer.from("pwned"), T0, {
      bob: 1,
    });
    await assert.rejects(
      () => node.engine.applyDelta(payload),
      DeltaError,
    );
    assert.deepEqual(await readdir(outside), []);
    assert.ok(!node.index.entries["link/evil.md"]);
  } finally {
    await node.cleanup();
  }
});

test("tombstone deletions through symlinked directories are rejected", async () => {
  const node = await makeEngine("alice");
  try {
    const outside = join(node.base, "..", `escape-del-${node.index.node}`);
    await mkdir(outside, { recursive: true });
    node.cleanup = async () => {
      await rm(node.base, { recursive: true, force: true });
      await rm(outside, { recursive: true, force: true });
    };
    await writeFile(join(outside, "victim.md"), "outside data");
    await symlink(outside, join(node.engine.root, "link"));
    // a stale entry pretends the victim was once synced under link/
    node.index.bumpEntry("link/victim.md", {
      sha256: "2".repeat(64),
      mtime: T0,
      size: 12,
    });
    const tomb = new DeltaWriter();
    tomb.addDeletion("link/victim.md", {
      mtime: T0,
      ver: { alice: 1, bob: 9 },
    });
    await assert.rejects(
      () => node.engine.applyDelta(tomb.getvalue()),
      DeltaError,
    );
    await readFile(join(outside, "victim.md")); // still there
  } finally {
    await node.cleanup();
  }
});
