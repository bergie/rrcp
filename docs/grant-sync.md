# Grant sync over RRCP (Dacar §11.4 / `profiles/grant-sync.md`)

This guide walks through synchronizing Dacar capability state — grants, revocations, and trust anchors — between two nodes using the RRCP spool. It is the policy-plane companion to [file-sync.md](file-sync.md): the same spool carries both, the same bearers, the same grade discipline. Where file sync moves user files, grant sync moves `cmd=lxm` jobs whose payloads are sealed LXMF Paper Messages carrying signed Dacar deltas (RRCP SPEC §9, Dacar SPEC §11.4).

For the protocol semantics read `profiles/grant-sync.md`; the transport cap trust boundary is its §9.2.

## How it fits together

A grant-sync node is one `dacar` store (the §13 Dacar node store: signing identity, namespace salt, CRDT state, durable outbox/sent box) plus an RRCP spool:

- **publish** (`dacar spool publish`) packs the store's pending deltas as sealed paper messages — the §11.3 artifacts, unchanged — and enqueues one `cmd=lxm` envelope per message into the spool's `tx/`. Grade routing follows the profile's grade/TTL policy (`profiles/grant-sync.md` §9.3): any REVOKE in the batch rides grade `0` (flash — every bearer, including LoRa satellite), pure grants ride `G`. The envelope `ttl` defaults to the Dacar intake horizon floor (180 days; raise both together for sneakernet-class deployments, Dacar §11.3).
- **transport** is whatever `rrcpd` / `rrcp-sneakernet` provides: RNS links, BLE, or a courier stick. The dacar CLI never talks to the network.
- **ingest** (`dacar spool ingest`) scans the spool's `rx/` for `cmd=lxm` jobs, unseals each payload with the node's own RNS identity (its `lxmf.delivery` private half), and feeds every delta through the §11.2.4 verify-on-ingest seam into the local CRDT — identical to RFed, LXMF, and optical paper.

Trust boundaries (`profiles/grant-sync.md` §9.2): the envelope's `cap` token answers *"may this sender inject a paper job into my spool"* — an `execute` GRANT on `rrcp:cmd:lxm`; the signature *inside* the seal answers *"is this grant real"* — verified by the store's own anchors. The two never conflate: `dacar spool publish` mints the transport cap from the store's own identity over the store's own salt, so when the spool receiver anchors on the same identity (the natural deployment — one identity is both the Dacar store admin and the RRCP spool owner) no out-of-band provisioning is needed. A courier that only carries jobs needs no grant at all.

## Prerequisites

Python 3.9+ with both canonical packages installed:

```sh
cd ../dacar/python && pip install -e ".[transport]"   # dacar + lxmf
cd ../rrcp/python && pip install -e .                 # rrcp + rns + dacar
```

Two node identities (one per node). The `dacar` CLI manages them in its store; the rrcp provisioning tool inspects the same format:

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

- `--peer-identity <file>` — offline: derives both the paper destination and the `rrcp.transport` envelope address from the file. No network needed, so provisioning works before either side has ever announced.
- `<peer hash|alias>` — online: RNS-recalled; the peer must have announced first (same requirement as `paper export`).

Revocations ride flash automatically — no flag needed:

```sh
dacar --store ./store-a revoke <grantee-hash> calibrate sensor:wind
dacar --store ./store-a spool publish ./spool --outbox --peer-identity ./receiver.identity
# → queued 1 cmd=lxm job(s) in ./spool/tx (grade 0, ...)
```

## 2. Move the spool (any bearer)

The spool directory is portable (§2): the same `rrcpd` daemon drains `tx/` over an RNS link, `rrcp-sneakernet` loads it onto a stick, and a courier trip delivers it. After delivery, the RRCP dispatcher's §5 pipeline lands the envelope in the receiver's `rx/` — either rrcpd running with the `lxm` handler (its dispatcher merges into its replicated policy), or the store-centric flow:

```sh
# on node B: ingest everything addressed to this spool's rx/
dacar --store ./store-b spool ingest ./spool
# stderr shows: ✔ ingested 1 delta(s) from 1/1 spool job(s) in ./spool/rx
```

- Consumed `cmd=lxm` jobs are removed from `rx/`; other commands belong to the RRCP dispatcher and are left untouched, so both tools can share a spool.
- The delta's issuer must be trusted on the receiver: its identity hash in the store's Root Trust Anchors and its Ed25519 key in the issuer cache (`dacar identity remember`) — the standard cross-node bootstrap (the sender announces on a live network; `identity remember` provisions it offline).
- Verification failures are dropped per-element (§11.2.4), never silent: re-run with `--verbose` logging to see rejections.

## 3. Provisions and overrides

| Flag | When |
|------|------|
| `--cap TOKEN` | The provisioned model: the receiver anchors on a *different* identity, and the operator passes a pre-minted `rrcp:cmd:lxm`/`execute` grant (e.g. from `dacar grant <peer> execute rrcp:cmd:lxm --no-apply -o`). |
| `--ttl SECONDS` | Raise the envelope lifetime for slow couriers. The floor is the intake horizon (`profiles/grant-sync.md` §9.3): an envelope expiring before its deltas become ingestible is a partition penalty, so revocations in particular must outlive the slowest receiver's horizon. |
| `--all` / `--sent` | Bootstrap and replay: the whole issuance (outbox + sent box) re-publishes idempotently — the CRDT merges, duplicates cost nothing. |

A revocation whose envelope expires before it merges is a partition penalty, not a security event — enforcement-critical checks stay on Dacar's synchronous §8 Challenge, never on the spool.

## 4. What lands where

| Store artifact | Role |
|----------------|------|
| `outbox.msgpack` | Deltas issued but not yet handed to a transport; drained by `spool publish --outbox` |
| `sent.msgpack` | The durable replay log — every delta ever handed to any transport; `spool publish --sent` re-sends idempotently |
| `state.msgpack` | The §6 CRDT state — fed by ingest, merged by LWW; never crosses the spool |
| `clock.msgpack` | The HLC — persists across boots so grants never move backwards |
| `spool/tx/` | Queued `cmd=lxm` envelopes, priority-ordered |
| `spool/rx/` | Delivered envelopes awaiting dispatch |

The xferlog (`spool/state/xferlog`, §5 accounting) records every hand-off with its bearer — the audit trail the "Observable states" principle wants.

## Troubleshooting

- **`unknown LXMF destination` on publish** — the peer's identity isn't recallable. Use `--peer-identity` (offline) or wait for its announce.
- **`rejected:cap-denied` in the rrcp xferlog** — the envelope `cap` did not authorize the sender on `rrcp:cmd:lxm`. Both sides must share the same namespace salt and trust anchor, or you must pass a provisioned `--cap`.
- **A delta never merges on ingest** — the issuer is unknown to the receiver (`err unknown-issuer` in the receiver's delta log): seed the issuer with `dacar identity remember` or the anchors list. Verify-on-ingest is transport-agnostic: a delta rejected here would also be rejected via RFed.
- **Job still in `tx/` after a courier trip** — custody semantics: the job waits for the CCS. Run the return trip; §4.2 reconciliation clears it.
- **Nothing in `rx/` on ingest** — the envelope was addressed to a different destination hash. The `dst` must be derivable from the receiver's identity; `--peer-identity` guarantees it.
