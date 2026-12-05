// Python-to-JavaScript transport interop over RNS TCP loopback.
//
// Node A (this JS process) scans a share, enqueues sync-manifest and
// sync-delta jobs carrying Dacar caps minted with the share owner's
// Ed25519 key, and pushes them to node B — a Python rrcpd-style child
// process (tests/_rrcp_node.py, the same peer the canonical suite
// uses) — over an RNS TCP link. B ingests, authorizes against its
// replicated Dacar policy using the link-attested identity, and applies
// the delta to its share.
//
// The owner keypair is generated here (Node WebCrypto) and handed to
// Python as PKCS#8 PEM + raw seed, which also asserts that both sides
// derive the same Dacar issuer hash (SHA-256(ed25519 pubkey)[:16]).

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import {
  mkdir,
  mkdtemp,
  readFile,
  rm,
  utimes,
  writeFile,
} from "node:fs/promises";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { Identity, Reticulum, setLogLevel } from "@reticulum/core";
import { FileStorageAdapter, TCPClientInterface } from "@reticulum/node";
import {
  Dispatcher,
  Envelope,
  nodeFs,
  RELATION_WRITE,
  ShareAuthority,
  SharePolicy,
  Spool,
} from "../src/index.js";
import { SyncEngine } from "../src/sync/engine.js";
import { SyncIndex } from "../src/sync/index.js";
import { Transport } from "../src/transport.js";

const SALT = new Uint8Array(32).map((_, i) => i);
// File timestamps use a fixed fictional moment so the synced content is
// deterministic, but envelope `created` stamps must track the real clock:
// the drain and the peer both evaluate expiry (created + ttl, SPEC §3.1)
// against the wall clock, and a pinned T0 silently expires once real
// time passes T0 + TTL (this test suite failed that way in early
// December 2026 — jobs vanished in purgeExpired before any send).
const T0 = 1795679000;
const NOW = Math.floor(Date.now() / 1000);
const PYTHON_DIR = fileURLToPath(new URL("../../python", import.meta.url));
const NODE_SCRIPT = join(PYTHON_DIR, "tests", "_rrcp_node.py");

const PYTHON_PROBE = () =>
  spawnSync("python3", ["-c", "import RNS"], {
    cwd: PYTHON_DIR,
    encoding: "utf-8",
  });
let pythonOk = null;

/**
 * Probe lazily with retries: under the default reporter every test file
 * runs in its own concurrently-spawned child process, and a python3 exec
 * can transiently ENOENT under that load (observed on Termux).
 * @returns {boolean}
 */
function pythonAvailable() {
  if (pythonOk !== null) return pythonOk;
  for (let attempt = 0; attempt < 3; attempt++) {
    if (PYTHON_PROBE().status === 0) {
      pythonOk = true;
      return true;
    }
  }
  pythonOk = false;
  return false;
}

async function freePort() {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

function bytesToHex(bytes) {
  let hex = "";
  for (const byte of bytes) hex += byte.toString(16).padStart(2, "0");
  return hex;
}

function hexToBytes(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++)
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return bytes;
}

function hlcClock() {
  let logical = 0;
  return { now: () => (BigInt(Date.now()) << 16n) | BigInt(logical++) };
}

async function await_(condition, timeoutMs = 45000, intervalMs = 200) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await condition()) return true;
    await new Promise((resolve) => setTimeout(resolve, intervalMs));
  }
  return false;
}

function rnsServerConfig(port) {
  return (
    "[reticulum]\nenable_transport = False\nshare_instance = No\n\n[interfaces]\n\n" +
    "  [[Loop Server]]\n" +
    "    type = TCPServerInterface\n" +
    "    interface_enabled = True\n" +
    "    listen_ip = 127.0.0.1\n" +
    `    listen_port = ${port}\n`
  );
}

test("python-to-javascript folder sync over RNS TCP loopback", async () => {
  if (!pythonAvailable()) {
    const probe = PYTHON_PROBE();
    return test.skip(
      `python3/RNS probe failed: status=${probe.status} error=${String(probe.error)}`,
    );
  }
  const port = await freePort();
  const base = await mkdtemp(join(tmpdir(), "rrcp-interop-"));
  const cleanup = () => rm(base, { recursive: true, force: true });
  const cfgB = join(base, "rns-b");
  await mkdir(cfgB, { recursive: true });
  await writeFile(join(cfgB, "config"), rnsServerConfig(port));

  const spoolARoot = join(base, "spool-a");
  const shareA = join(base, "share-a");
  const spoolBRoot = join(base, "spool-b");
  const shareB = join(base, "share-b");
  const readyFile = join(base, "nodeb.ready");
  const logFile = join(base, "nodeb.log");

  // owner credential: a full RNS identity, shared with the Python peer
  // as an RNS identity file (the raw 64-byte private-key layout is
  // interchangeable between reticulum-js and Python Reticulum). The
  // Dacar issuer hash is the identity hash — the same convention the
  // dacar CLI uses.
  const ownerSeed = new Uint8Array(64).map((_, i) => (170 + i) & 0xff);
  const ownerIdentity = await Identity.fromPrivateKey(ownerSeed);
  const ownerHashHex = bytesToHex(ownerIdentity.identityHash);
  const ownerIdentityPath = join(base, "owner.identity");
  await writeFile(ownerIdentityPath, await ownerIdentity.getPrivateKey());

  const childEnv = {
    ...process.env,
    PYTHONPATH: `${PYTHON_DIR}:${process.env.PYTHONPATH || ""}`,
  };
  const child = spawn(
    "python3",
    [
      NODE_SCRIPT,
      join(base, "rns-b"),
      spoolBRoot,
      shareB,
      join(base, "identity-b"), // created by the child when missing
      ownerIdentityPath,
      Buffer.from(SALT).toString("hex"),
      readyFile,
      logFile,
      join(base, "nodeb-events.log"),
    ],
    { env: childEnv, stdio: ["ignore", "pipe", "pipe"] },
  );
  const childErr = [];
  child.stderr.on("data", (chunk) => childErr.push(chunk));
  child.stdout.on("data", (chunk) => childErr.push(chunk));
  let rns = null;
  try {
    assert.ok(
      await await_(() =>
        readFile(readyFile, "utf-8").then(
          () => true,
          () => false,
        ),
      ),
      "peer node never signalled readiness",
    );
    // ready file: `<transport destination hash> <identity hash>`
    const [destHex, identityHex] = (await readFile(readyFile, "utf-8"))
      .trim()
      .split(" ");
    const stage = (name) =>
      writeFile(join(base, "stages.log"), `${name}\n`, { flag: "a" });
    await stage("child-ready");

    // -- boot the JS node A with a TCP client interface ----------------
    setLogLevel("ERROR");
    const cfgA = join(base, "rns-a");
    await mkdir(cfgA, { recursive: true });
    rns = new Reticulum({ storageAdapter: new FileStorageAdapter(cfgA) });
    await stage("rns-booted");
    const tcp = new TCPClientInterface({ host: "127.0.0.1", port });
    await tcp.connect();
    rns.addInterface(tcp, true);
    await stage("tcp-connected");

    const identityA = await Identity.generate();
    const spool = new Spool(spoolARoot, nodeFs);
    const policy = new SharePolicy(
      hexToBytes(ownerHashHex),
      SALT,
      await ownerIdentity.getPublicKey(),
    );
    const index = new SyncIndex("notes", shareA, "nodejs");
    const engine = new SyncEngine(index, shareA, nodeFs, NOW);
    const dispatcher = new Dispatcher(spool, policy, {}, NOW);
    const transport = await Transport.create({
      identity: identityA,
      spool,
      dispatcher,
      rns,
      stamps: false,
    });
    await stage("transport-created");

    // -- local edit, scan, enqueue both jobs ---------------------------
    const note = join(shareA, "gear", "anchor-watch.md");
    await mkdir(join(note, ".."), { recursive: true });
    const content = Buffer.from(
      `# Anchor watch\n\n${"interoperable prose. ".repeat(120)}`,
    );
    await writeFile(note, content);
    await utimes(note, T0, T0);
    await engine.scan();
    assert.deepEqual(index.entries["gear/anchor-watch.md"].ver, { nodejs: 1 });
    await stage("scanned");

    const authority = new ShareAuthority("notes", ownerIdentity, SALT, hlcClock());
    const cap = await authority.mint(RELATION_WRITE, identityA.identityHash);
    const common = {
      v: "1",
      grade: "A",
      src: bytesToHex(identityA.identityHash),
      dst: destHex,
      created: String(NOW),
      ttl: "604800",
      cap,
    };
    await spool.enqueue(
      new Envelope(
        {
          ...common,
          id: "00000001",
          cmd: "sync-manifest",
          args: "share=notes",
        },
        engine.manifestPayload(),
      ),
    );
    await spool.enqueue(
      new Envelope(
        { ...common, id: "00000002", cmd: "sync-delta", args: "share=notes" },
        await engine.buildPullDelta(["gear/anchor-watch.md"]),
      ),
    );
    assert.equal((await spool.jobs("tx")).length, 2);
    await stage("enqueued");

    // -- connect to the Python peer and drain --------------------------
    assert.ok(
      await await_(async () => {
        const recalled = await rns.transport.recallIdentity(
          hexToBytes(identityHex),
          true,
        );
        return recalled !== null && recalled !== undefined;
      }),
      "peer identity never arrived via announce",
    );
    await transport.connect(hexToBytes(identityHex));
    await stage("connected");
    assert.ok(
      await await_(async () => (await spool.jobs("tx")).length === 0),
      "spool never drained",
    );

    // -- verify the Python peer applied the sync -----------------------
    const received = join(shareB, "gear", "anchor-watch.md");
    assert.ok(
      await await_(() =>
        readFile(received).then(
          () => true,
          () => false,
        ),
      ),
      "peer share never received the synced file",
    );
    const receivedContent = await readFile(received);
    assert.ok(Buffer.from(receivedContent).equals(content));
    assert.ok(
      await await_(async () => {
        try {
          const log = await readFile(logFile, "utf-8");
          return log.includes("manifest") && log.includes("delta");
        } catch {
          return false;
        }
      }, 15000),
      "peer dispatcher log missing both verb records",
    );
    const log = await readFile(logFile, "utf-8");
    assert.ok(log.includes("delta written=['gear/anchor-watch.md']"));
  } finally {
    await rns?.stop?.().catch(() => {});
    child.kill("SIGTERM");
    await new Promise((resolve) => setTimeout(resolve, 300));
    if (child.exitCode === null) child.kill("SIGKILL");
    const errText = Buffer.concat(childErr).toString().trim();
    if (errText) {
      console.log(`\npeer stderr:\n${errText.slice(-3000)}`);
    }
    await cleanup();
  }
});
