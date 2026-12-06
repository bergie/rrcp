# RRCP Workload Profile: Grant & Policy Sync (`cmd=lxm`)

- **Profile version:** 1.0.0
- **Status:** Working Specification
- **Registry reference:** SPEC.md §10 (shipped profile)
- **License:** CC0 1.0 Universal (Public Domain Dedication)

RRCP carries Dacar capability operations — grants, revocations, and trust anchors — as sealed LXMF Paper Messages riding the spool, giving a node's Dacar store the same delay-tolerant convergence the Folder Sync profile gives user files. Policy follows the user across bearers the policy plane's own transports cannot reach: RFed broadcast and direct LXMF require RNS reachability, while a sealed paper job rides any SPEC.md §4 convergence layer, including sneakernet mounts and air-gapped optical transfer.

This document is normative. The protocol core it builds on — spool, envelope wire format, transport, dispatcher — is specified in `SPEC.md` §2–§5; operator setup instructions live in `docs/grant-sync.md`.

## Profile registration

| Field | Value |
|-------|-------|
| Commands | `lxm` |
| Payload format | Profile-owned: sealed LXMF Paper Message (upstream format); RRCP never parses beyond the unseal/title boundary |
| Grade mapping | Revocations → `0` (flash); bootstrap (trust anchors, namespace salt) → `A` (priority); grants and ordinary deltas → `G` (normal) |
| Dacar scopes | `rrcp:cmd:lxm` with the `execute` relation (the remote-execution command convention) |
| Rejection vocabulary | `unseal-failed`, `title-denied`, `batch-empty` |

The payload carried is always the Dacar §5.3 Delta — self-addressed (issuer hash), self-timed (HLC), and self-signed — never the store artifact. The store (host-versioned JSON or equivalent) is a node-local concern and MUST NOT cross the spool: syncing snapshots would turn LWW merges into file-level `.sync-conflict-*` accidents, while operations merge idempotently by HLC (LWW) and are safe to replay, reorder, and re-deliver.

## 9.1 The `lxm` Handler

`cmd=lxm` is a generic sealed-payload delivery handler. The envelope payload is a sealed LXMF Paper Message (upstream format, `proto=lxmf-paper role=seal`) addressed to the receiving node's `lxmf.delivery` destination hash. The handler:

1. **Unseal:** Decrypt via the local factotum (`proto=lxmf-paper role=unseal`). Unsealing failure is a rejected job (`rejected=<id>:unseal-failed` in the CCS/report vocabulary, SPEC.md §4.2, §3.1), never a silent drop.
2. **Title dispatch:** Dispatch the plaintext LXMF payload by title:
   - `dacar/sync/delta` — a single Dacar §5.3 Delta; feed through Dacar verify-on-ingest and merge into the local store's LWW-Element-Set.
   - `dacar/sync/batch` — a MessagePack array of Delta payloads; every element MUST be verified and applied individually, invalid ones dropped alone, never all-or-nothing (Dacar SPEC §11.2.4).
   - Any other title — local policy decides; receivers MAY reject with `rejected=<id>:title-denied`.

   Every unsealed `cmd=lxm` job also surfaces its contents on the §5 receipt (`title`, `source` hash, plaintext content), independent of whether the receiver's dispatcher runs an integrated Dacar policy: hosts whose policy store lives above the dispatcher (e.g. a graph-owned Dacar store) apply the same verified operations there, and hosts with an integrated dispatcher merge them into the dispatcher's own policy. Both consumers process identical LWW-Element-Set operations, so applying twice is idempotent and the stores converge.
3. **Commit:** The normal §5 commit path applies (`seen/`, report, xferlog). The store persists after every accepted grant, before the envelope is deleted.

## 9.2 Trust Boundaries

Two independent questions MUST NOT be conflated:

- The envelope's `cap` token (SPEC.md §3.1) answers *"may this sender inject a paper job into my spool"* — verified by the §5 dispatcher against the sender's Dacar authority for the `rrcp:cmd:lxm` object with the `execute` relation (the remote-execution command convention).
- The signature inside the seal (and the Delta's own signature beneath it) answers *"is this grant real"* — resolved by Dacar verify-on-ingest against the store's trust anchors. The Delta's issuer signature is the sole authority on the grant; transport-layer identities (link attestation, paper-message sender) never re-sign or substitute for it.

The plaintext payload shape is identical to what arrives via RFed or direct LXMF (Dacar SPEC §11): one Delta format, three transports. A sealed batch is pure packing (Dacar §11.2.4) and adds no trust or ordering.

## 9.3 Grade & TTL Policy

| Traffic | Grade | Envelope `ttl` |
|---------|-------|----------------|
| Revocations | `0` (flash) | ≥ Dacar intake horizon `H` |
| Bootstrap (trust anchors, namespace salt) | `A` (priority) | ≥ `H` |
| Grants and ordinary policy deltas | `G` (normal) | ≥ `H` |

Envelope TTL and Dacar's HLC intake horizon are different clocks but MUST be sized compatibly: an expired envelope is deleted (SPEC.md §3.1), so a policy job's `ttl` MUST be at least as long as the slowest receiver's configured intake horizon `H` — Dacar SPEC §11.3 recommends 365 days for air-gapped and sneakernet-class transports. A revocation whose envelope expires before it merges is a partition penalty, not a security event.

Sealed packets are single-use (ephemeral X25519 key agreement), so a replayed job fails unsealing or deduplicates on `seen/` (§5); either way it costs the receiver nothing beyond Dacar's verify-on-ingest ordering (§9 of the Dacar SPEC). The `xferlog` records the bearer per job, so every grant's custody trail — which stick, which courier, which link — stays auditable.

## 9.4 Fail-Closed Bootstrap

A receiver with no policy state fails closed: every `cap` verification (§5 step 3) and every Delta ingest is rejected until the store holds at least one trust anchor. The initial anchor set — and the spool's namespace salt where the deployment uses one — is therefore a local provisioning act: written to the spool's `state/` by a provisioning tool, or carried on the sneakernet mount itself (SPEC.md §4.3), never received as unsealed network traffic. Once anchors exist, subsequent grant state converges via sealed `cmd=lxm` jobs like any other policy traffic.

## 9.5 Deliberate Non-Goals

- **No RRCP-mediated enforcement.** Store-and-forward gives eventual consistency only; a revocation in transit is a partition penalty. Enforcement-critical and destructive operations still require Dacar's synchronous Challenge over an RNS Link (Dacar SPEC §8) and MUST NOT ride RRCP.
- **No policy-plane routing.** The spool carries sealed payloads opaquely; RRCP never parses titles beyond the `cmd=lxm` boundary, and the Dacar topic/namespace isolation (Dacar SPEC §11.1) remains the operator's concern.
