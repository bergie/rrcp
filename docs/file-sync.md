# Setting up file sync with RRCP

This guide walks through a working two-node folder sync using the reference Python implementation (`python/rrcpd`). It reflects the live setup used to verify the daemon: two nodes exchanging manifests, pull requests, and deltas over Reticulum, with every job authorized by Dacar capability tokens.

For the protocol itself, read `SPEC.md`. The JavaScript port ships the same daemons (`javascript/bin/rrcpd.js`, `rrcp-gateway.js`) with identical flags; see the last section.

## How it fits together

An RRCP sync node is one `rrcpd` process owning:

- a **spool** (`--spool`) — the crash-safe job queue
- a **share root** (`--share-root`) — the local directory being synchronized
- an **RNS identity** (`--identity`) — the node's Reticulum identity
- the share **owner key** (`--owner-key`) and **namespace salt** (`--salt`) — the Dacar provisioning shared by every node participating in the share

Nodes talk the sync verb loop (§6.2, `profiles/file-sync.md`): each side periodically sends a **sync-manifest** (its sorted file index with version vectors); the receiver compares vectors, pulls what it misses (`sync-pull`), pushes what the sender lacks (`sync-delta`), and answers every manifest with its own manifest (flagged `no_ack=1`) so one-sided edits are discovered in both directions. Replies are addressed to the sender of the triggering job, so a node with no `--peer` configured still syncs as long as someone connects to it.

In this reference provisioning every participating node holds the share owner key and mints its own capability tokens; receivers verify the tokens offline against the owner's pinned public key. Finer-grained key distribution — per-peer grants issued by a single owner and propagated to nodes over the mesh — is what [grant-sync.md](grant-sync.md) covers (`profiles/grant-sync.md`): the spool carries the owner's signed Dacar deltas as sealed `cmd=lxm` paper jobs, and every port's dispatcher verifies and merges them into its local policy state.

## Prerequisites

Python 3.9+ with the canonical package installed:

```sh
cd python
pip install -e .
```

That pulls in `rns` (Reticulum) and `dacar` — both are the canonical libraries the spec is written against.

## 1. Provision the share

These steps happen once per share, on any machine (they only produce small files to copy around).

**Node identities** — one per node, generated (or inspected) with the RRCP provisioning tool. Each command is idempotent: an existing file is loaded and re-printed, never regenerated:

```sh
rrcp-provision identity node-a.identity
# identity: 229f6248223ec5096f94b21b7b00f2bd
# destination: 096f0e32eff4d7d050690ce5a29eec70  # use as --peer on remote nodes

rrcp-provision identity node-b.identity
```

The `destination:` line is the node's `rrcp.transport` destination hash — exactly the value other nodes pass as `--peer`. Because it is derived offline from the identity, **both sides can be wired up before either daemon ever boots**, and nobody has to scrape it from a running daemon's log.

**Share owner identity** — a full RNS identity whose hash is the Dacar trust anchor for the share (the issuer of every grant):

```sh
rrcp-provision owner owner.identity
# owner: 8f3a1c9b2e4d7011aabbccddeeff0011  # Dacar trust anchor / issuer hash
```

The owner identity is an ordinary RNS identity file — the same format the `dacar` CLI manages — so key material moves between the tools unchanged.

**Namespace salt** — 32 random bytes, shared by all nodes of the share. Dacar's own CLI manages it (along with the grant state); initializing the owner's Dacar store with the owner identity gives you both:

```sh
dacar init --store dacar-owner --identity owner.identity   # random salt
dacar config show --reveal --store dacar-owner             # prints the 64-hex salt
```

The `primary` salt value is what every node passes as `--salt`.

Distribute to each node: its identity file, plus the owner identity and the salt (all nodes of a share hold the same owner key and salt in this reference provisioning). See "Adding a peer" below for the finer-grained flow, where nodes hold only grants instead of the owner key.

## 2. Reticulum interfaces

Each node needs an RNS config directory. Two nodes on the same network can use AutoInterface; for a deterministic setup over TCP, node B listens and node A dials:

`rns-b/config`:

```ini
[reticulum]
enable_transport = False
share_instance = No

[interfaces]

  [[Loop Server]]
    type = TCPServerInterface
    interface_enabled = True
    listen_ip = 127.0.0.1
    listen_port = 42471
```

`rns-a/config`:

```ini
[reticulum]
enable_transport = False
share_instance = No

[interfaces]

  [[Loop Client]]
    type = TCPClientInterface
    interface_enabled = True
    target_host = 127.0.0.1
    target_port = 42471
```

On a real mesh, use AutoInterface, RNode, or whatever bearers your network has — RRCP is bearer-agnostic above the RNS layer. Note that the `--peer` argument takes the peer's *transport destination hash*, which is only reachable once paths have propagated; startup ordering is self-healing because `rrcpd` retries every five seconds.

## 3. Run the nodes

Node A owns existing files and dials node B; node B just listens (note: no `--peer` needed on B — it syncs over A's inbound link):

```sh
# node B — start first, note the printed destination hash
rrcpd --spool spool-b --share notes --share-root ~/notes-b \
      --node lilleoe --identity node-b.identity \
      --owner-key owner.identity --salt <salt-hex> \
      --rns-config rns-b --interval 15
# rrcpd: announcing 096f0e32eff4d7d050690ce5a29eec70

# node A — --peer is B's announced destination hash
rrcpd --spool spool-a --share notes --share-root ~/notes-a \
      --node tdeck --identity node-a.identity \
      --owner-key owner.identity --salt <salt-hex> \
      --rns-config rns-a --interval 15 \
      --peer 096f0e32eff4d7d050690ce5a29eec70
```

`--node` is the node's name in version vectors — give every node a distinct name and never reuse one. `--interval` is the scan/manifest cadence in seconds. Both nodes can carry `--peer` pointing at each other for proactive pushes in both directions; one side suffices. The foreground invocation is fine for a walkthrough; once the share is proven working, wire it into your platform's per-user service manager so the node survives logins and reboots — see [autostart.md](autostart.md).

## 4. What you should see

With a file in `~/notes-a`, node A's log shows the first push and node B's accounting shows the verbs arriving:

```text
# node A stderr
rrcpd: announcing 229f6248223ec5096f94b21b7b00f2bd
rrcpd: queued 1 changed entries

# spool-b/state/xferlog
1795829907 d91b31e92f362d09b860c23253a1e454 638 3 - A sync-manifest delivered
1795829907 d91b31e92f362d09b860c23253a1e454 659 2 - G sync-delta delivered
```

Now create a file on node B (which has no `--peer`):

```sh
mkdir -p ~/notes-b/logbook
echo "Logbook entry from lilleoe." > ~/notes-b/logbook/day-1.md
```

Within one scan interval it appears in `~/notes-a/logbook/day-1.md`: A's periodic manifest reaches B, B answers with its own manifest (`no_ack=1`), A discovers the unknown path and pulls it, B replies with a delta. `spool-a/state/xferlog` then shows B's manifests and the pull-replied delta arriving.

Restarts are safe: each node persists its share index to `spool/state/sync-<share>.ndb` and resumes from it, so a rebooted node does not re-version files that are already on disk.

## 5. Reading the spool

- `spool/tx/` — outbound jobs, priority-then-FIFO by filename (grade `A` manifests and pulls, grade `G` deltas)
- `spool/rx/` — inbound jobs awaiting dispatch; emptied as they are processed
- `spool/seen/` — replay markers; a duplicate receipt means a byte-identical retransmission (or a pull-replied delta you already had) was safely ignored
- `spool/state/xferlog` — one line per processed job: `timestamp src bytes duration_ms bearer grade cmd status`
- `spool/state/sync-<share>.ndb` — the persisted share index

## Adding a peer

**Shared owner key (simplest).** Every node holds the owner identity: a new node needs its own identity, the owner identity, the salt, the share name, and one existing node's destination hash as `--peer`. Its first inbound manifest triggers the reply-manifest handshake and it converges without further configuration.

**Provisioned grants (finer-grained).** A peer does not need the owner key — it can hold only grant tokens minted by the owner. The issuer hashes follow the RNS identity convention, so the `dacar` CLI can mint them directly (base64url or hex tokens both work as `--cap` values):

```sh
# on the owner's machine: mint read and write grants for the peer
rrcp-provision identity new-node.identity       # peer runs this, shares the identity hash
dacar grant <peer-identity-hash> write rrcp:sync:notes --no-apply > write.grant
dacar grant <peer-identity-hash> read  rrcp:sync:notes --no-apply > read.grant
```

Each grant payload prints as hex on stdout — directly usable as an RRCP `--cap` value (SPEC.md §3.1 allows base64url-or-hex tokens). The peer pins the owner's public key instead of holding it — `rrcpd` prints what it needs if you pass only `--owner-public-key`:

```sh
rrcpd --spool spool-c --share notes --share-root ~/notes-c \
      --node tdeck2 --identity new-node.identity \
      --owner-public-key <owner 64-byte RNS public key as hex> \
      --cap write=$(cat write.grant) --cap read=$(cat read.grant) \
      --salt <salt-hex> --rns-config rns-c --interval 15 \
      --peer 096f0e32eff4d7d050690ce5a29eec70
```

`--cap` labels each token with the relation it grants (`read`, `write`, or `execute` for remote-execution commands like `rss-fetch`); at startup the daemon verifies every share-relation token against the pinned owner key and checks it actually grants this node on the share, so a mistyped or stale token fails fast instead of producing jobs every receiver rejects. Grant/revocation propagation through the mesh is covered by [grant-sync.md](grant-sync.md) (`profiles/grant-sync.md`): the owner publishes signed Dacar deltas as sealed `cmd=lxm` paper jobs, and every port's dispatcher unseals, verifies, and merges them into its replicated policy state — revocations take effect through LWW without re-provisioning.

## Multiple shares

One daemon can sync several folder hierarchies over a single identity, destination, and spool — no per-share processes or identities. Declare the share set in a config file with `[share:NAME]` sections; `root` is required, and `peer`, `max_file_bytes`, `ignore`, and `caps` are per-share options (the global `--peer` is the default):

```ini
[share:notes]
root = ~/notes
peer = 096f0e32eff4d7d050690ce5a29eec70

[share:rngit-lilleoe]
root = ~/lilleoe
max_file_bytes = 1048576
ignore = *.draft target/
```

```sh
rrcpd --spool spool-a --config rrcpd.conf \
      --node tdeck --identity node-a.identity \
      --owner-key owner.identity --salt <salt-hex> \
      --rns-config rns-a --interval 15
```

Every job names its share, and the §5 Dacar authorization evaluates against the claimed `rrcp:sync:<share>` — each share keeps its own caps, version vectors (`state/sync-<share>.ndb`), and (optionally) its own peer. A job naming a share the node does not mount is rejected outright, so a peer granted on one share cannot push into another mounted share. Peers holding provisioned grants label their tokens per share (`--cap notes/write=<token> --cap books/write=<token>`); unlabeled tokens are only accepted when a single share is mounted. The `--share`/`--share-root` flags remain the one-share shorthand and cannot be combined with `--config`.

### Provisioned grants in the config file

When a node holds only provisioned grants, the tokens can live in the config file instead of being passed as `--cap` flags. A global `[caps]` section provides default tokens for every mounted share; a per-share `caps` option (space-separated `relation=TOKEN` entries) overrides the global defaults for the relations it names — relations not named keep the global token. CLI `--cap` tokens, when given, override the config for their relation:

```ini
[caps]
read  = <wildcard-grant-token>
write = <wildcard-grant-token>

[share:notes]
root = ~/notes

[share:archive]
root = ~/archive
caps = read=<read-only-token>
```

```sh
rrcpd --spool spool --config rrcpd.conf \
      --node tdeck --identity node.identity \
      --owner-public-key <owner-64-byte-public-key-hex> \
      --salt <salt-hex> --peer <peer-destination-hash>
```

Tokens are Dacar grant payloads (base64url or hex), verified against the pinned owner key at startup exactly as with `--cap` — a mistyped or stale token fails fast instead of producing jobs every receiver rejects.

## JavaScript implementation

The JS port is a browser-portable library (injectable filesystem adapter, `@reticulum/*` transport): `javascript/src/` mirrors the Python modules one-to-one and cross-language parity is enforced by fixtures. The same `rrcpd`/`rrcp-gateway` daemon CLIs ship as `javascript/bin/*.js` with the same flags as the Python ones (`--no-stamps` opts out of the RNS 1.6.2 announce PoW, whose node fast-stamp engine the daemons install on boot); the `javascript/test/interop.test.js` suite still proves the python↔js wire parity directly, booting `Reticulum`, wiring `buildHandlers` into a `Dispatcher`, and syncing with a real Python peer over an RNS TCP link. Its `buildHandlers` routes by share over a `ShareMount` map, exactly like the Python daemon.

## Troubleshooting

- **`no announced identity known for ...`** at startup — the peer's announce has not propagated yet; `rrcpd` retries every five seconds, so this is normal for the first seconds after a cold start.
- **`duplicate` receipts in xferlog** — expected and harmless: a byte-identical retransmission, or a pull-reply for content that already arrived by direct push, was ignored by replay protection.
- **`rejected:handler-error`** — a handler raised; with current versions this should not occur, and the job is left uncommitted so a later delivery can retry it.
- **`rejected:cap-denied`** — the job's Dacar token did not authorize the sender for the required relation (`read` for pulls, `write` for manifests and deltas). Check that both nodes share the same owner identity and salt, and that the sending node holds the owner key (or carries a provisioned grant for the relation, see "Adding a peer").
- **Nothing syncs and no xferlog lines appear** — check that the RNS interfaces actually connected (`rrcpd` prints nothing about interfaces; run `rnstatus` from the `rns` package against the same config), and that `--peer` holds the peer's destination hash as printed by its `rrcpd: announcing ...` line.
