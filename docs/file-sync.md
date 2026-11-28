# Setting up file sync with RRCP

This guide walks through a working two-node folder sync using the reference Python implementation (`python/rrcpd`). It reflects the live setup used to verify the daemon: two nodes exchanging manifests, pull requests, and deltas over Reticulum, with every job authorized by Dacar capability tokens.

For the protocol itself, read `SPEC.md`. For the JavaScript library, see the last section — there is no JS daemon yet, but the same wiring is exercised by the interop test.

## How it fits together

An RRCP sync node is one `rrcpd` process owning:

- a **spool** (`--spool`) — the crash-safe job queue
- a **share root** (`--share-root`) — the local directory being synchronized
- an **RNS identity** (`--identity`) — the node's Reticulum identity
- the share **owner key** (`--owner-key`) and **namespace salt** (`--salt`) — the Dacar provisioning shared by every node participating in the share

Nodes talk the §6.2 verb loop: each side periodically sends a **sync-manifest** (its sorted file index with version vectors); the receiver compares vectors, pulls what it misses (`sync-pull`), pushes what the sender lacks (`sync-delta`), and answers every manifest with its own manifest (flagged `no_ack=1`) so one-sided edits are discovered in both directions. Replies are addressed to the sender of the triggering job, so a node with no `--peer` configured still syncs as long as someone connects to it.

In this reference provisioning every participating node holds the share owner key and mints its own capability tokens; receivers verify the tokens offline against the owner's pinned public key. Finer-grained key distribution (per-peer grants issued by a single owner) is future work — see "Adding a peer" below.

## Prerequisites

Python 3.9+ with the canonical package installed:

```sh
cd python
pip install -e .
```

That pulls in `rns` (Reticulum) and `dacar` — both are the canonical libraries the spec is written against.

## 1. Provision the share

These steps happen once per share, on any machine (they only produce small files to copy around).

**Share owner key** — an Ed25519 key whose public hash is the Dacar trust anchor for the share:

```python
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

key = Ed25519PrivateKey.generate()
open("owner.pem", "wb").write(key.private_bytes(
    serialization.Encoding.PEM,
    serialization.PrivateFormat.PKCS8,
    serialization.NoEncryption(),
))
```

**Namespace salt** — 32 random bytes, shared by all nodes of the share:

```sh
python3 -c "import os; print(os.urandom(32).hex())"
```

**Node identities** — one per node, generated before first boot:

```sh
python3 -c "import RNS; RNS.Identity().to_file('node-a.identity')"
python3 -c "import RNS; RNS.Identity().to_file('node-b.identity')"
```

Distribute to each node: its identity file, plus `owner.pem` and the salt (all nodes of a share hold the same owner key and salt in this reference provisioning).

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
      --owner-key owner.pem --salt <salt-hex> \
      --rns-config rns-b --interval 15
# rrcpd: announcing 096f0e32eff4d7d050690ce5a29eec70

# node A — --peer is B's announced destination hash
rrcpd --spool spool-a --share notes --share-root ~/notes-a \
      --node tdeck --identity node-a.identity \
      --owner-key owner.pem --salt <salt-hex> \
      --rns-config rns-a --interval 15 \
      --peer 096f0e32eff4d7d050690ce5a29eec70
```

`--node` is the node's name in version vectors — give every node a distinct name and never reuse one. `--interval` is the scan/manifest cadence in seconds. Both nodes can carry `--peer` pointing at each other for proactive pushes in both directions; one side suffices.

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

Because every node holds the owner key in this provisioning, a new node only needs: its own identity, the owner key, the salt, the share name, and one existing node's destination hash as `--peer`. Its first inbound manifest triggers the reply-manifest handshake and it converges without further configuration.

To grant a peer without handing it the owner key, mint caps with the owner key on your machine and provision the peer with a policy that pins the owner's public key — see `rrcp.auth.ShareAuthority.mint` and `rrcp.auth.SharePolicy`. Wiring that flow into the CLI is future work; the library API is there.

## JavaScript implementation

The JS port is a browser-portable library (injectable filesystem adapter, `@reticulum/*` transport): `javascript/src/` mirrors the Python modules one-to-one and cross-language parity is enforced by fixtures. For Node.js daemon-style usage, mirror the wiring in `javascript/test/interop.test.js` — it boots `Reticulum`, creates the transport, wires `buildHandlers` into a `Dispatcher`, and syncs with a real Python peer over an RNS TCP link (that test is the python↔js interop proof).

## Troubleshooting

- **`no announced identity known for ...`** at startup — the peer's announce has not propagated yet; `rrcpd` retries every five seconds, so this is normal for the first seconds after a cold start.
- **`duplicate` receipts in xferlog** — expected and harmless: a byte-identical retransmission, or a pull-reply for content that already arrived by direct push, was ignored by replay protection.
- **`rejected:handler-error`** — a handler raised; with current versions this should not occur, and the job is left uncommitted so a later delivery can retry it.
- **`rejected:cap-denied`** — the job's Dacar token did not authorize the sender for the required relation (`read` for pulls, `write` for manifests and deltas). Check that both nodes share the same `owner.pem` and salt, and that the sending node holds the owner key.
- **Nothing syncs and no xferlog lines appear** — check that the RNS interfaces actually connected (`rrcpd` prints nothing about interfaces; run `rnstatus` from the `rns` package against the same config), and that `--peer` holds the peer's destination hash as printed by its `rrcpd: announcing ...` line.
