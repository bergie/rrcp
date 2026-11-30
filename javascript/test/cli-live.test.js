// Live CLI integration: the real `rrcp-gateway`, `rrcpd`, and `rrcp`
// executables talking RNS over a TCP loopback.
//
// Node-side only (spawns children). Mirrors the verified live demo in
// docs/remote-exec.md: the requester's rrcpd enqueues an `rss-fetch`
// job (via the `rrcp` CLI) addressed to the gateway; the gateway fetches
// a local HTTP feed, replies with a sync-delta carrying the entries as
// Markdown notes, and the rrcpd applies them into its share root.

import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { createServer } from "node:http";
import net from "node:net";
import { mkdtemp, readFile, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import test from "node:test";

import { transportDestinationHash } from "../src/transport.js";
import { bytesToHex } from "../src/cli/args.js";
import { loadIdentityFile } from "../src/cli/identity.js";
import { main as provisionMain } from "../src/cli/rrcp-provision.js";

const execFileAsync = promisify(execFile);
const SALT_HEX = "00".repeat(32);

/** @returns {Promise<number>} a free TCP port */
function freePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.listen(0, "127.0.0.1", () => {
      const port = server.address().port;
      server.close(() => resolve(port));
    });
    server.on("error", reject);
  });
}

/** Minimal poll-until helper. */
async function waitFor(what, timeoutMs, probe, context = null) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    if (await probe()) return;
    if (Date.now() > deadline) {
      let detail = "";
      if (context) {
        for (const [name, child] of Object.entries(context)) {
          detail += `\n--- ${name} stderr ---\n${await child.stderrText()}`;
        }
      }
      throw new Error(`timed out waiting for ${what}${detail}`);
    }
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
}

const FEED_XML = `<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0"><channel>
<title>Harbour Lights</title>
<link>https://harbour.example/</link>
<item>
  <title>Anchor watch</title>
  <link>https://harbour.example/anchor-watch</link>
  <guid>harbour-anchor-watch-1</guid>
  <pubDate>Mon, 02 Feb 2026 10:00:00 GMT</pubDate>
  <description><![CDATA[All clear. <b>Check</b> the rode.]]></description>
</item>
<item>
  <title>Fog signal test</title>
  <link>https://harbour.example/fog</link>
  <guid>harbour-fog-2</guid>
  <pubDate>2026-02-03T08:00:00Z</pubDate>
  <description>Two blasts every minute.</description>
</item>
</channel></rss>`;

/** @returns {any} a child process with a growing stderr buffer */
function spawnChild(args) {
  const child = spawn(process.execPath, args, {
    stdio: ["ignore", "pipe", "pipe"],
    env: process.env.RRCP_LOG_LEVEL ? process.env : undefined,
  });
  let stderrText = "";
  child.stderr?.setEncoding("utf-8");
  child.stderr?.on("data", (chunk) => {
    stderrText += chunk;
  });
  child.stderrText = async () => stderrText;
  return child;
}

function spawnGateway(base, { gatewayIdentity, ownerIdentity, rnsPort, commands }) {
  return spawnChild([
    join(import.meta.dirname, "../bin/rrcp-gateway.js"),
    "--spool", join(base, "gateway-spool"),
    "--share", "notes",
    "--node", "gateway",
    "--identity", gatewayIdentity,
    "--owner-key", ownerIdentity,
    "--salt", SALT_HEX,
    "--rns-config", join(base, "rns-gateway"),
    "--tcp-listen", `127.0.0.1:${rnsPort}`,
    ...commands.flatMap((command) => ["--command", command]),
    "--no-stamps",
  ]);
}

function spawnDaemon(base, { requesterIdentity, ownerIdentity, rnsPort, gatewayDestination, shareRoot }) {
  return spawnChild([
    join(import.meta.dirname, "../bin/rrcpd.js"),
    "--spool", join(base, "spool"),
    "--share", "notes",
    "--share-root", shareRoot,
    "--node", "requester",
    "--identity", requesterIdentity,
    "--owner-key", ownerIdentity,
    "--salt", SALT_HEX,
    "--rns-config", join(base, "rns-requester"),
    "--peer", gatewayDestination,
    "--tcp", `127.0.0.1:${rnsPort}`,
    "--interval", "2",
    "--no-stamps",
  ]);
}

test("live: rrcp CLI → gateway → sync-delta reply lands in the rrcpd share", async (t) => {
  const base = await mkdtemp(join(tmpdir(), "rrcp-live-"));
  const rnsPort = await freePort();
  const httpPort = await freePort();

  // -- local HTTP feed server ------------------------------------------
  const httpServer = createServer((_req, res) => {
    res.writeHead(200, { "content-type": "application/rss+xml" });
    res.end(FEED_XML);
  });
  await new Promise((resolve) => httpServer.listen(httpPort, "127.0.0.1", resolve));

  // -- identities via the rrcp-provision CLI ---------------------------
  const ownerIdentity = join(base, "owner.identity");
  const gatewayIdentity = join(base, "identity-gateway");
  const requesterIdentity = join(base, "identity-requester");
  assert.equal(await provisionMain(["owner", ownerIdentity]), 0);
  assert.equal(await provisionMain(["identity", gatewayIdentity]), 0);
  assert.equal(await provisionMain(["identity", requesterIdentity]), 0);

  // the requester learns the gateway's transport destination the same way
  // a human operator would: rrcp-provision prints it; the test derives
  // the same hash from the provisioned identity file
  const gatewayIdentityLoaded = await loadIdentityFile(gatewayIdentity);
  const gatewayDestination = bytesToHex(
    transportDestinationHash(gatewayIdentityLoaded.identityHash),
  );

  // -- the gateway, as a real child process -----------------------------
  const gateway = spawnGateway(base, {
    gatewayIdentity,
    ownerIdentity,
    rnsPort,
    commands: ["rss-fetch"],
  });
  t.after(() => gateway.kill("SIGTERM"));
  t.after(() => httpServer.close());
  if (!process.env.RRCP_KEEP) {
    t.after(() => rm(base, { recursive: true, force: true }));
  }
  await waitFor("gateway announce", 30000, async () => {
    const out = await gateway.stderrText();
    return out.includes("rrcp-gateway: announcing");
  });

  // -- the requester rrcpd, as a real child process ---------------------
  const shareRoot = join(base, "share");
  const requester = spawnDaemon(base, {
    requesterIdentity,
    ownerIdentity,
    rnsPort,
    gatewayDestination,
    shareRoot,
  });
  t.after(() => requester.kill("SIGTERM"));
  await waitFor("rrcpd announce", 30000, async () => {
    const out = await requester.stderrText();
    return out.includes("rrcpd: announcing");
  });

  // -- enqueue the rss-fetch job via the real rrcp CLI ------------------
  const { stdout } = await execFileAsync(process.execPath, [
    join(import.meta.dirname, "../bin/rrcp.js"),
    "--spool", join(base, "spool"),
    "--identity", requesterIdentity,
    "--owner-key", ownerIdentity,
    "--salt", SALT_HEX,
    "--peer", gatewayDestination,
    "--cmd", "rss-fetch",
    "--arg", `url=http://127.0.0.1:${httpPort}/feed.xml`,
    "--arg", "feed=harbour",
  ]);
  assert.match(stdout, /queued /);

  // -- the note lands in the requester's share --------------------------
  const notesDir = join(shareRoot, "rss", "harbour");
  await waitFor(
    "fetched notes",
    60000,
    async () => {
    try {
      return (await readdir(notesDir)).length >= 2;
      } catch {
        return false;
      }
    },
    { gateway, requester },
  );
  const files = (await readdir(notesDir)).sort();
  assert.equal(files.length, 2);
  assert.match(files[0], /^\d{8}-anchor-watch-[0-9a-f]{8}\.md$/);
  assert.match(files[1], /^\d{8}-fog-signal-test-[0-9a-f]{8}\.md$/);
  const note = await readFile(join(notesDir, files[0]), "utf-8");
  assert.match(note, /^# Anchor watch$/m);
  assert.match(note, /^- Link: https:\/\/harbour\.example\/anchor-watch$/m);
  assert.ok(note.includes("All clear. Check the rode."));

  // both spools account the exchange: the gateway processes the
  // rss-fetch; the requester delivers the gateway's sync-delta reply
  const requesterLog = await readFile(join(base, "spool", "state", "xferlog"), "utf-8");
  assert.match(requesterLog, /sync-delta delivered/);
  const gatewayLog = await readFile(
    join(base, "gateway-spool", "state", "xferlog"),
    "utf-8",
  );
  assert.match(gatewayLog, /rss-fetch delivered/);

  // repeated fetches deduplicate through per-URL seen-state: a second
  // rss-fetch with the same URL carries no new entries, so no reply
  await execFileAsync(process.execPath, [
    join(import.meta.dirname, "../bin/rrcp.js"),
    "--spool", join(base, "spool"),
    "--identity", requesterIdentity,
    "--owner-key", ownerIdentity,
    "--salt", SALT_HEX,
    "--peer", gatewayDestination,
    "--cmd", "rss-fetch",
    "--arg", `url=http://127.0.0.1:${httpPort}/feed.xml`,
    "--arg", "feed=harbour",
  ]);
  await waitFor("second fetch round-trip", 30000, async () => {
    // the second rss-fetch must have been delivered by the gateway
    const log = await readFile(
      join(base, "gateway-spool", "state", "xferlog"),
      "utf-8",
    );
    return log.split("rss-fetch delivered").length - 1 >= 2;
  });
  // and the note count is unchanged (no duplicates)
  const filesAfter = (await readdir(notesDir)).sort();
  assert.deepEqual(filesAfter, files);
});
