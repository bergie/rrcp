# Setting up file sync with RRCP

This guide walks through a working two-node folder sync using the reference Python implementation (`python/rrcpd`). It reflects the live setup that verified the daemon. Two nodes exchange manifests, pull requests, and deltas over Reticulum. Dacar capability tokens authorize every job.

For the protocol itself, read `SPEC.md`. The JavaScript port ships the same daemons (`javascript/bin/rrcpd.js`, `rrcp-gateway.js`) with identical flags. See the last section.

## How it fits together

An RRCP sync node is one `rrcpd` process. The process owns:

- a **spool** (`--spool`), the crash-safe job queue
- a **share root** (`--share-root`), the local directory that the node synchronizes
- an **RNS identity** (`--identity`), the Reticulum identity of the node
- the share **owner key** (`--owner-key`) and **namespace salt** (`--salt`), the Dacar provisioning that every node of the share holds

Nodes talk the sync verb loop (§6.2, `profiles/file-sync.md`). Each side periodically sends a **sync-manifest** (its sorted file index with version vectors). The receiver compares vectors. It pulls what it misses (`sync-pull`). It pushes what the sender lacks (`sync-delta`). It answers every manifest with its own manifest (flagged `no_ack=1`). One-sided edits are then discovered in both directions. Replies go to the sender of the triggering job. A node with no `--peer` configured still syncs when someone connects to it.

In this reference provisioning, every participating node holds the share owner key and mints its own capability tokens. Receivers verify the tokens offline against the pinned public key of the owner. Finer-grained key distribution is per-peer grants issued by a single owner and propagated over the mesh. [grant-sync.md](grant-sync.md) covers that flow (`profiles/grant-sync.md`). The spool carries the signed Dacar deltas of the owner as sealed `cmd=lxm` paper jobs. The dispatcher of every port verifies and merges them into its local policy state.

## Prerequisites

Python 3.9+ with the canonical package installed:

```sh
cd python
pip install -e .
```

That pulls in `rns` (Reticulum) and `dacar`. Both are the canonical libraries that the spec is written against.

## 1. Provision the share

These steps happen once per share, on any machine (they only produce small files to copy around).

**Node identities**. One per node, generated (or inspected) with the RRCP provisioning tool. Each command is idempotent. The tool loads and re-prints an existing file. It never regenerates the file:

```sh
rrcp-provision identity node-a.identity
# identity: 229f6248223ec5096f94b21b7b00f2bd
# destination: 096f0e32eff4d7d050690ce5a29eec70  # use as --peer on remote nodes

rrcp-provision identity node-b.identity
```

The `destination:` line is the `rrcp.transport` destination hash of the node. Other nodes pass exactly that value as `--peer`. The hash derives offline from the identity. Both sides can be wired up before either daemon ever boots. Nobody has to scrape it from the log of a running daemon.

**Share owner identity**. A full RNS identity whose hash is the Dacar trust anchor for the share (the issuer of every grant):

```sh
rrcp-provision owner owner.identity
# owner: 8f3a1c9b2e4d7011aabbccddeeff0011  # Dacar trust anchor / issuer hash
```

The owner identity is an ordinary RNS identity file. It uses the same format that the `dacar` CLI manages. Key material moves between the tools unchanged.

**Namespace salt**. 32 random bytes, shared by all nodes of the share. The `dacar` CLI manages it (along with the grant state). Initialize the Dacar store of the owner with the owner identity. That gives you both:

```sh
dacar init --store dacar-owner --identity owner.identity   # random salt
dacar config show --reveal --store dacar-owner             # prints the 64-hex salt
```

The `primary` salt value is what every node passes as `--salt`.

Distribute to each node its identity file, the owner identity, and the salt. All nodes of a share hold the same owner key and salt in this reference provisioning. See "Adding a peer" below for the finer-grained flow. In that flow, nodes hold only grants instead of the owner key.

## 2. Reticulum interfaces

Each node needs an RNS config directory. Two nodes on the same network can use AutoInterface. For a deterministic setup over TCP, node B listens and node A dials:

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

On a real mesh, use AutoInterface, RNode, or whatever bearers your network has. RRCP is bearer-agnostic above the RNS layer. The `--peer` argument takes the *transport destination hash* of the peer. That hash is only reachable once paths have propagated. Startup ordering is self-healing because `rrcpd` retries every five seconds.

## 3. Run the nodes

Node A owns existing files and dials node B. Node B just listens. Node B needs no `--peer` (it syncs over the inbound link of A):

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

`--node` is the name of the node in version vectors. Give every node a distinct name and never reuse one. `--interval` is the scan and manifest cadence in seconds. Both nodes can carry `--peer` and point at each other for proactive pushes in both directions. One side suffices. The foreground invocation suits a walkthrough. Once the share works, wire it into the per-user service manager of your platform so the node survives logins and reboots. See [autostart.md](autostart.md).

## 4. What you see

With a file in `~/notes-a`, the log of node A shows the first push. The accounting of node B shows the verbs as they arrive:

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

Within one scan interval it appears in `~/notes-a/logbook/day-1.md`. The periodic manifest of A reaches B. B answers with its own manifest (`no_ack=1`). A discovers the unknown path and pulls it. B replies with a delta. `spool-a/state/xferlog` then shows the manifests of B and the pull-replied delta.

Restarts are safe. Each node persists its share index to `spool/state/sync-<share>.ndb` and resumes from it. A rebooted node does not re-version files that are already on disk.

## 5. Reading the spool

- `spool/tx/`: outbound jobs, priority-then-FIFO by filename (grade `A` manifests and pulls, grade `G` deltas)
- `spool/rx/`: inbound jobs that wait for dispatch. The dispatcher empties the directory as it processes the jobs.
- `spool/seen/`: replay markers. A duplicate receipt means replay protection ignored a byte-identical retransmission (or a pull-replied delta that you already had).
- `spool/state/xferlog`: one line per processed job. The line holds `timestamp src bytes duration_ms bearer grade cmd status`.
- `spool/state/sync-<share>.ndb`: the persisted share index.

## Adding a peer

**Shared owner key (simplest).** Every node holds the owner identity. A new node needs its own identity, the owner identity, the salt, the share name, and the destination hash of one existing node as `--peer`. Its first inbound manifest triggers the reply-manifest handshake. It converges without further configuration.

**Provisioned grants (finer-grained).** A peer does not need the owner key. It can hold only grant tokens minted by the owner. The issuer hashes follow the RNS identity convention, so the `dacar` CLI can mint them directly (base64url or hex tokens both work as `--cap` values):

```sh
# on the owner's machine: mint read and write grants for the peer
rrcp-provision identity new-node.identity       # peer runs this, shares the identity hash
dacar grant <peer-identity-hash> write rrcp:sync:notes --no-apply > write.grant
dacar grant <peer-identity-hash> read  rrcp:sync:notes --no-apply > read.grant
```

Each grant payload prints as hex on stdout. You can use it directly as an RRCP `--cap` value (SPEC.md §3.1 allows base64url-or-hex tokens). The peer pins the public key of the owner instead of holding the key. `rrcpd` prints what it needs when you pass only `--owner-public-key`:

```sh
rrcpd --spool spool-c --share notes --share-root ~/notes-c \
      --node tdeck2 --identity new-node.identity \
      --owner-public-key <owner 64-byte RNS public key as hex> \
      --cap write=$(cat write.grant) --cap read=$(cat read.grant) \
      --salt <salt-hex> --rns-config rns-c --interval 15 \
      --peer 096f0e32eff4d7d050690ce5a29eec70
```

`--cap` labels each token with the relation it grants (`read`, `write`, or `execute` for remote-execution commands like `rss-fetch`). At startup the daemon verifies every share-relation token against the pinned owner key. It also checks that the token grants this node on the share. A mistyped or stale token then fails fast instead of producing jobs that every receiver rejects. [grant-sync.md](grant-sync.md) covers grant and revocation propagation through the mesh (`profiles/grant-sync.md`). The owner publishes signed Dacar deltas as sealed `cmd=lxm` paper jobs. The dispatcher of every port unseals, verifies, and merges them into its replicated policy state. Revocations take effect through LWW without re-provisioning.

## Multiple shares

One daemon can sync several folder hierarchies over a single identity, destination, and spool. No per-share processes or identities exist. Declare the share set in a config file with `[share:NAME]` sections. `root` is required. `peer`, `max_file_bytes`, `ignore`, and `caps` are per-share options (the global `--peer` is the default):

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

Every job names its share. The §5 Dacar authorization evaluates against the claimed `rrcp:sync:<share>`. Each share keeps its own caps, version vectors (`state/sync-<share>.ndb`), and (optionally) its own peer. The node rejects a job that names a share it does not mount. A peer granted on one share cannot push into another mounted share. Peers with provisioned grants label their tokens per share (`--cap notes/write=<token> --cap books/write=<token>`). The system accepts unlabeled tokens only when a single share is mounted. The `--share` and `--share-root` flags remain the one-share shorthand. You cannot combine them with `--config`.

### Provisioned grants in the config file

When a node holds only provisioned grants, the tokens can live in the config file instead of the `--cap` flags. A global `[caps]` section provides default tokens for every mounted share. A per-share `caps` option (space-separated `relation=TOKEN` entries) overrides the global defaults for the relations it names. Relations not named keep the global token. CLI `--cap` tokens override the config for their relation when given:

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

Tokens are Dacar grant payloads (base64url or hex). The daemon verifies them against the pinned owner key at startup, exactly as with `--cap`. A mistyped or stale token then fails fast instead of producing jobs that every receiver rejects.

## JavaScript implementation

The JS port is a browser-portable library (injectable filesystem adapter, `@reticulum/*` transport). `javascript/src/` mirrors the Python modules one-to-one. Fixtures enforce cross-language parity. The same `rrcpd` and `rrcp-gateway` daemon CLIs ship as `javascript/bin/*.js` with the same flags as the Python ones. `--no-stamps` opts out of the RNS 1.6.2 announce PoW. The daemons install the node fast-stamp engine of that RNS version on boot. The `javascript/test/interop.test.js` suite proves the python-to-js wire parity directly. It boots `Reticulum`, wires `buildHandlers` into a `Dispatcher`, and syncs with a real Python peer over an RNS TCP link. Its `buildHandlers` routes by share over a `ShareMount` map, exactly like the Python daemon.

## Troubleshooting

- **`no announced identity known for ...`** at startup. The announce of the peer has not propagated yet. `rrcpd` retries every five seconds. This is normal for the first seconds after a cold start.
- **`duplicate` receipts in xferlog**. Expected and harmless. Replay protection ignored a byte-identical retransmission, or a pull-reply for content that already arrived by direct push.
- **`rejected:handler-error`**. A handler raised an error. This indicates a defect. The job stays uncommitted so a later delivery can retry it.
- **`rejected:cap-denied`**. The Dacar token of the job did not authorize the sender for the required relation (`read` for pulls, `write` for manifests and deltas). Check that both nodes share the same owner identity and salt. Check that the sending node holds the owner key (or carries a provisioned grant for the relation, see "Adding a peer").
- **Nothing syncs and no xferlog lines appear**. Check that the RNS interfaces actually connected. `rrcpd` prints nothing about interfaces. Run `rnstatus` from the `rns` package against the same config. Also check that `--peer` holds the destination hash of the peer as printed by its `rrcpd: announcing ...` line.
