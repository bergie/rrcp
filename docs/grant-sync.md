# Grant sync over RRCP (Dacar §11.4, `profiles/grant-sync.md`)

This guide walks through the synchronization of Dacar capability state between two nodes over the RRCP spool. The state covers grants, revocations, and trust anchors. This guide is the policy-plane companion to [file-sync.md](file-sync.md). The same spool carries both workloads. The same bearers and the same grade discipline apply. File sync moves user files. Grant sync moves `cmd=lxm` jobs. Their payloads are sealed LXMF Paper Messages that carry signed Dacar deltas (RRCP SPEC §9, Dacar SPEC §11.4).

Read `profiles/grant-sync.md` for the protocol semantics. Its §9.2 defines the transport cap trust boundary.

## How it fits together

A grant-sync node is one `dacar` store (the §13 Dacar node store: signing identity, namespace salt, CRDT state, durable outbox and sent box) plus an RRCP spool:

- **publish** (`dacar spool publish`) packs the pending deltas of the store as sealed paper messages. The messages are the §11.3 artifacts, unchanged. It enqueues one `cmd=lxm` envelope per message into the `tx/` directory of the spool. Grade routing follows the grade and TTL policy of the profile (`profiles/grant-sync.md` §9.3). Any REVOKE in the batch rides grade `0` (flash, every bearer including LoRa satellite). Pure grants ride `G`. The envelope `ttl` defaults to the Dacar intake horizon floor of 180 days. Raise both together for sneakernet-class deployments (Dacar §11.3).
- **transport** is whatever `rrcpd` or `rrcp-sneakernet` provides: RNS links, BLE, or a courier stick. The `dacar` CLI never talks to the network.
- **ingest** (`dacar spool ingest`) scans the `rx/` directory of the spool for `cmd=lxm` jobs. It unseals each payload with the own RNS identity of the node (the `lxmf.delivery` private half). It feeds every delta through the §11.2.4 verify-on-ingest seam into the local CRDT. This is identical to RFed, LXMF, and optical paper.

The trust boundaries are in `profiles/grant-sync.md` §9.2. The envelope `cap` token answers one question: may this sender inject a paper job into my spool? The answer is an `execute` GRANT on `rrcp:cmd:lxm`. The signature inside the seal answers the other question: is this grant real? The store verifies it with its own anchors. The two checks stay separate. `dacar spool publish` mints the transport cap from the store identity over the store salt. The spool receiver then anchors on the same identity in the natural deployment. One identity is both the Dacar store admin and the RRCP spool owner. No out-of-band provisioning is needed then. A courier that only carries jobs needs no grant at all.

## Prerequisites

Python 3.9+ with both canonical packages installed:

```sh
cd ../dacar/python && pip install -e ".[transport]"   # dacar + lxmf
cd ../rrcp/python && pip install -e .                 # rrcp + rns + dacar
```

Two node identities (one per node). The `dacar` CLI manages them in its store. The rrcp provisioning tool inspects the same format:

```sh
dacar --store ./store-a init            # node A (the grant issuer)
dacar --store ./store-b init            # node B (the policy receiver)

# the receiver's identity file is what "offline addressing" needs on A
cp store-b/identity ./receiver.identity
```

A `--store` is the Dacar §13 layout: `config`, `identity`, `state.msgpack`, `clock.msgpack`, `outbox.msgpack`, `sent.msgpack`.

## 1. Issue and publish a grant

```sh
# a grant issued on node A — applied locally AND enqueued to the outbox
dacar --store ./store-a grant <grantee-hash> calibrate sensor:wind
# stderr shows: ✔ granted ... (outbox queued for publish --outbox)

# pack it as a sealed paper message and enqueue cmd=lxm jobs
dacar --store ./store-a spool publish ./spool --outbox --peer-identity ./receiver.identity
# stderr shows: ✔ queued 1 cmd=lxm job(s) in ./spool/tx (grade G, ttl 15552000s)
#               dst     : <rrcp.transport hash> (rrcp.transport)
```

The peer addressing:

- `--peer-identity <file>` works offline. It derives both the paper destination and the `rrcp.transport` envelope address from the file. It needs no network. Provisioning works before either side has ever announced.
- `<peer hash or alias>` works online. RNS recalls the peer identity. The peer must have announced first (the same requirement as `paper export`).

Revocations ride flash automatically. You need no flag:

```sh
dacar --store ./store-a revoke <grantee-hash> calibrate sensor:wind
dacar --store ./store-a spool publish ./spool --outbox --peer-identity ./receiver.identity
# → queued 1 cmd=lxm job(s) in ./spool/tx (grade 0, ...)
```

## 2. Move the spool (any bearer)

The spool directory is portable (§2). The same `rrcpd` daemon drains `tx/` over an RNS link. `rrcp-sneakernet` loads it onto a stick. A courier trip delivers it. After delivery, the §5 pipeline of the RRCP dispatcher lands the envelope in the `rx/` directory of the receiver. Two receivers exist. `rrcpd` can run with the `lxm` handler, and its dispatcher merges the delta into its replicated policy. Or you use the store-centric flow:

```sh
# on node B: ingest everything addressed to this spool's rx/
dacar --store ./store-b spool ingest ./spool
# stderr shows: ✔ ingested 1 delta(s) from 1/1 spool job(s) in ./spool/rx
```

- Ingest removes consumed `cmd=lxm` jobs from `rx/`. Other commands belong to the RRCP dispatcher and stay untouched. Both tools can share a spool.
- The delta issuer must be trusted on the receiver. Its identity hash sits in the Root Trust Anchors of the store. Its Ed25519 key sits in the issuer cache (`dacar identity remember`). This is the standard cross-node bootstrap. The sender announces on a live network. `identity remember` provisions it offline.
- Ingest drops failed elements per-element (§11.2.4), never silent. Run it again with `--verbose` logging to see the rejections.

## 3. Provisions and overrides

| Flag | When |
|------|------|
| `--cap TOKEN` | The provisioned model. The receiver anchors on a different identity. The operator passes a pre-minted `execute` grant on `rrcp:cmd:lxm` (for example from `dacar grant <peer> execute rrcp:cmd:lxm --no-apply -o`). |
| `--ttl SECONDS` | Raise the envelope lifetime for slow couriers. The floor is the intake horizon (`profiles/grant-sync.md` §9.3). An envelope that expires before its deltas become ingestible is a partition penalty. Revocations in particular must outlive the horizon of the slowest receiver. |
| `--all` and `--sent` | Bootstrap and replay. The whole issuance (outbox and sent box) re-publishes idempotently. The CRDT merges. Duplicates cost nothing. |

A revocation whose envelope expires before it merges is a partition penalty, not a security event. Enforcement-critical checks stay on the synchronous §8 Challenge of Dacar, never on the spool.

## 4. What lands where

| Store artifact | Role |
|----------------|------|
| `outbox.msgpack` | Deltas issued but not yet handed to a transport. `spool publish --outbox` drains them. |
| `sent.msgpack` | The durable replay log of every delta ever handed to any transport. `spool publish --sent` re-sends idempotently. |
| `state.msgpack` | The §6 CRDT state. Ingest feeds it. LWW merges it. It never crosses the spool. |
| `clock.msgpack` | The HLC. It persists across boots, so grants never move backwards. |
| `spool/tx/` | Queued `cmd=lxm` envelopes, priority-ordered. |
| `spool/rx/` | Delivered envelopes awaiting dispatch. |

The xferlog (`spool/state/xferlog`, §5 accounting) records every hand-off with its bearer. It is the audit trail that the Observable states principle wants.

## Troubleshooting

- **`unknown LXMF destination` on publish**. The identity of the peer is not recallable. Use `--peer-identity` (offline) or wait for its announce.
- **`rejected:cap-denied` in the rrcp xferlog**. The envelope `cap` did not authorize the sender on `rrcp:cmd:lxm`. Both sides must share the same namespace salt and trust anchor. Or you must pass a provisioned `--cap`.
- **A delta never merges on ingest**. The receiver does not know the issuer (`err unknown-issuer` in the delta log of the receiver). Seed the issuer with `dacar identity remember` or the anchors list. Verify-on-ingest is transport-agnostic. A delta rejected here is also rejected via RFed.
- **A job stays in `tx/` after a courier trip**. Custody semantics apply. The job waits for the CCS. Run the return trip. §4.2 reconciliation clears it.
- **Nothing in `rx/` on ingest**. The envelope was addressed to a different destination hash. The `dst` must be derivable from the identity of the receiver. `--peer-identity` guarantees that.
