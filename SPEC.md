# Reticulum-to-Reticulum Copy (RRCP) Protocol & Spool Specification

- **Version:** 1.0.0-draft
- **Status:** Working Specification
- **License:** CC0 1.0 Universal (Public Domain Dedication)

## 1. Overview & Design Goals

Reticulum-to-Reticulum Copy (RRCP) is a delay-tolerant, grade-scheduled store-and-forward spooling and remote execution protocol built on top of the Reticulum Network Stack (Link, Request, and Resource).

RRCP synthesizes proven patterns from three eras of intermittent networking:

- **UUCP (Unix-to-Unix Copy):** Priority-graded spool queues (`0`, `A`, `G`, `W`), bearer-aware `MaxGrade` link policies, bang-path smart-host routing (`!`), and declarative remote execution (`X.*` / `rrx` commands).
- **NNCP (Node-to-Node Copy):** Single-file self-contained spool envelopes, content-addressed `seen/` replay protection, and bearer-agnostic sneakernet portability.
- **DTN Bundle Protocol v7 (RFC 9171):** Explicit bundle Time-To-Live (`ttl`), hop-by-hop custody/retention with Compressed Custody Signals (CCS), reactive byte-offset resumption, and disposition reporting (`REPORT_DELIVERY` / `REPORT_DELETION`).

### Companion Tooling Nomenclature

To avoid collisions with standard Reticulum utilities (`rncp`, `rnsh`, `rnpath`, `rnstatus`, `rnx`), RRCP defines the following command family:

- `rrcpd` — Spool scheduler, convergence layer transport daemon (`uucico` role), and execution dispatcher (`uuxqt` role).
- `rrcp` — Enqueue a file transfer or folder sync batch into `/sys/spool/rrcp/tx/`.
- `rrx` — Enqueue a remote execution request (`X.*` equivalent).
- `rrstat` — Inspect spool queues, priority grades, custody state, and `xferlog` accounting.

### Primary Reference Workload: Bidirectional Folder Sync

RRCP defines Folder Sync (`sync-*` commands) as its foundational built-in workload, providing lightweight file synchronization for Markdown notes, rngit working trees, and configuration directories across embedded devices (ESP32-S3 / T-Deck Max), mobile hosts, and always-on smart-hosts without requiring continuous connectivity or heavy CRDT runtimes.

A secondary built-in workload, Grant & Policy Sync (§9), carries Dacar capability operations — grants, revocations, trust anchors — as sealed LXMF Paper Messages over the same spool, giving a node's capability store delay-tolerant convergence over bearers the policy plane's own transports (RFed broadcast, direct LXMF) cannot reach: air-gapped devices, sneakernet sticks, and constrained radios offline for days.

## 2. Spool Directory Architecture (`/sys/spool/rrcp`)

An RRCP node maintains a single crash-safe spool directory on local persistent storage (microSD, flash, or POSIX filesystem). All state transitions between directories MUST use atomic `rename()` on the same filesystem.

```text
/sys/spool/rrcp/
├── tmp/          # Partial inbound/outbound files being written or resumed
├── tx/           # Outbound queue sorted lexicographically by <grade>-<ts>-<id>
├── custody/      # Outbound jobs awaiting hop-by-hop Custody Acceptance (CCS)
├── rx/           # Completed inbound jobs awaiting local execution (rrcpd)
├── seen/         # Zero-byte marker files named by <sha256> for replay deduplication
└── state/        # Sync manifests, peer watermarks, and xferlog accounting
```

### 2.1 Spool Filename Convention

Every queued job in `tx/`, `custody/`, and `rx/` is stored as a single self-contained file named:

```text
<grade>-<unix_ts_hex8>-<id8>.rrcp
```

- `<grade>`: Single ASCII character (0–9, A–Z, a–z) ordered by ASCII code point (`0` = highest priority, `z` = lowest priority). Lexicographical directory sorting automatically yields strict priority-then-FIFO ordering.
- `<unix_ts_hex8>`: 8-character lowercase hex UNIX epoch timestamp (seconds).
- `<id8>`: 8-character lowercase hex random/sequence identifier ensuring filename uniqueness.

### 2.2 Standard Priority Grades

| Grade | Class | Typical Bearer Policy | Intended Workloads |
|-------|-------|-----------------------|--------------------|
| `0` | Flash | All bearers (incl. Satellite / LoRa) | Distress/SOS, safety alarms, capability revocations (§9), custody ACKs |
| `A` | Priority | LoRa, BLE, Cellular, Wi-Fi | LXMF messages, sync-manifest / sync-pull triggers, NomadNet page requests |
| `G` | Normal | BLE, Metered Satellite, Cellular, Wi-Fi | Folder sync deltas (`sync-delta`), rngit commits, kosync progress |
| `W` | Bulk | Unmetered Wi-Fi / Cheap Cellular | Wallabag/RSS `rnews` batches, pre-split EPUB bundles, media attachments |

## 3. Envelope Wire Format (`.rrcp` Bundle)

An `.rrcp` file consists of an ASCII ndb-style header block, a blank line (`\n\n`), and an optional binary payload body. Because Reticulum Link and Resource provide transport encryption and SHA-256 integrity over active links, the `.rrcp` envelope remains inspectable at rest while carrying cryptographic provenance via `@reticulum/dacar`.

### 3.1 Header Fields

```text
v=1
id=019a4f12
grade=G
src=4d12e890aabbccdd1122334455667788
dst=8f3a1c9b2e4d7011aabbccddeeff0011
via=8f3a1c9b2e4d7011aabbccddeeff0011!99aa11223344556677889900aabbccdd
created=1795679520
ttl=3628800
flags=custody,report-del
cmd=sync-delta
args=share=notes base_seq=41 new_seq=42
sha256=4b825dc642cb6eb9a060e54bf8d69288fbee49041234567890abcdef12345678
cap=<base64url-or-hex-dacar-token>

<binary payload of length matching sha256>
```

| Field | Required | Description |
|-------|----------|-------------|
| `v` | Yes | Protocol version (1). |
| `id` | Yes | 8-hex-char unique job identifier. |
| `grade` | Yes | Single-character priority grade (0–z). |
| `src` | Yes | 32-hex-char Reticulum destination hash of originating node. |
| `dst` | Yes | 32-hex-char Reticulum destination hash of final target node. |
| `via` | No | Optional UUCP bang-path (`hop1!hop2!dst`) for explicit smart-host relay. |
| `created` | Yes | UNIX creation timestamp (seconds). |
| `ttl` | Yes | Lifetime in seconds. Any node holding the job past `created + ttl` MUST delete it (emitting `REPORT_DELETION` if `report-del` is set). |
| `flags` | No | Comma-separated DTN flags: `custody`, `report-deliv`, `report-del`. |
| `cmd` | Yes | Target execution handler name (allowlisted on receiver). |
| `args` | No | Space-separated `key=value` parameters passed to `cmd`. |
| `sha256` | Yes | SHA-256 hex digest of the binary payload after `\n\n` (omitted or empty if 0-byte payload). |
| `cap` | Yes | Attenuated `@reticulum/dacar` capability token authorizing `cmd` and `args`. |

## 4. Transport Mapping & Convergence Layers

RRCP separates spool scheduling from link transport, operating across three Convergence Layer Adapters (CLAs).

### 4.1 Reticulum Link / Request / Resource CLA (Primary)

Each configured Reticulum interface is assigned a policy tuple (`max_grade`, `max_bytes`):

| Interface | `max_grade` | `max_bytes` |
|-----------|-------------|-------------|
| SX1262 LoRa | `A` | 2048 |
| BLE / Serial Tether | `G` | 262144 |
| Wi-Fi / Ethernet | `z` | unlimited |

When a Reticulum Link to a next-hop peer is active:

- **Opportunistic Drain:** The sender scans `tx/` in lexicographical order, skipping jobs where `job.grade > link.max_grade` or `job.bytes > link.max_bytes`, and purging expired jobs (`now > created + ttl`).
- **Small Control Jobs** (≤ 380 bytes, e.g. `sync-pull`, `sync-manifest`): Sent directly via `link.request("/rrcp/exec", raw_envelope)` for single-packet round-trip execution.
- **Bulk Data Jobs** (> 380 bytes, e.g. `sync-delta`): Sent via Reticulum Resource with metadata `{ "rrcp_id": id, "sha256": sha256, "offset": resume_offset }`.
- **Reactive Fragmentation / Resume:** If a Resource transfer aborts mid-stream, the receiver retains the partial file in `tmp/<sha256>.part`. On reconnect, the receiver advertises `offset=<bytes_received>` in its handshake response so transmission resumes from offset.
- **Turn-Taking (MASTER / SLAVE):** On half-duplex bearers (LoRa), the link initiator drains eligible `tx/` jobs first, sends a `TURN` request (`link.request("/rrcp/turn")`), and yields the channel so the peer drains its `tx/` queue before closing or idling.

### 4.2 Hop-by-Hop Custody & Compressed Custody Signals (CCS)

When a job carries `flags=custody`:

- After transmitting the job to the next hop, the sender moves the `.rrcp` file from `tx/` to `custody/` rather than deleting it.
- Once the receiver verifies `sha256` and writes the job safely to its own `rx/` (or `tx/` if relaying), it returns a Compressed Custody Signal (CCS) administrative record (`cmd=rrcp-ccs`, `grade=0`) listing accepted job IDs:

  ```text
  accepted=019a4f12,019a4f13
  rejected=019a4f14:cap-denied
  ```

- Upon receiving `accepted` for an ID, the sender deletes the file from `custody/`. If `custody/` retains an unacknowledged job past a configurable retransmit timeout, it copies it back to `tx/` for retry.

### 4.3 Sneakernet & LXMF Paper CLAs

- **Sneakernet CLA:** Removable media (USB stick, microSD) acts as a dumb courier between nodes that share no network. Because a stick written by one implementation must be ingestible by any other, the media layout is part of the interchange format:

  ```text
  <mount>/rrcp/
  ├── in/          # envelopes addressed to nodes down-route
  ├── tmp/         # staging for atomic rename() onto in/
  └── delivered/   # zero-byte ingest ledger, named by envelope sha256
  ```

  A mount operation runs in two phases. **Unload:** the mounting node consumes every `in/` envelope addressed to one of its own destination hashes (identity or transport destination), ingesting it into `rx/` after `sha256` and ingest-bound verification, marking `delivered/<digest>`, and removing the file; envelopes addressed elsewhere stay for later hops on a multi-drop route; expired envelopes are deleted (§3.1); junk is consumed un-read. The §5 dispatcher then runs with `bearer=sneakernet` — a self-attested physical-media bearer, so the `cap` token is the entire security model. **Load:** the node drains eligible `tx/` jobs onto `in/` under its §4.1 policy tuple (`max_grade`, media budget), skipping jobs already in the receiver's `delivered/` ledger and jobs expiring before courier ETA. Custody-flagged jobs move to `custody/` until the CCS returns on a later trip (§4.2); unflagged jobs are consumed like on any other bearer. `delivered/` markers garbage-collect by mtime with the `seen/` horizon (§5). Reply jobs are addressed to the triggering job's `src`, so sneakernet-addressed envelopes should carry `dst=<peer identity hash>` — the address a peer knows offline.
- **LXMF Paper CLA:** Jobs under 2 KB with `grade=0` or `grade=A` MAY be sealed via `/sys/factotum` (`proto=lxmf-paper`) into `lxm://` QR codes for optical air-gapped transfer. The matching inbound path is the `cmd=lxm` handler (§9): a sealed paper message received on any bearer is unsealed and dispatched by its LXMF title.

## 5. Execution Dispatcher (`rrcpd`) & Replay Protection

When a job lands in `rx/`:

1. **Deduplication:** Check if `seen/<sha256>` (or `seen/<src>-<id>`) exists. If present, delete the duplicate from `rx/` and send a duplicate CCS ACK if custody was requested.
2. **Expiration Check:** If `now > created + ttl`, delete the job and emit `REPORT_DELETION` (`reason=expired`) if `report-del` is set.
3. **Dacar Authorization:** Verify `cap` via factotum (`proto=dacar role=verify`) against the job's `src`, `cmd`, and `args` (e.g. `scope=rrcp:sync:notes`). Reject unauthorized jobs immediately.
4. **Allowlisted Handler Execution:** Dispatch `cmd` to the registered local handler (e.g. NoFlo subgraph or native C++ worker) — the built-in set covers the §6.2 sync verbs, the §4.2 CCS and §3.1 report records, and the §9 `lxm` sealed-payload delivery handler. Arbitrary shell execution is forbidden. A handler may reject the job with a terminal reason (`unseal-failed`, `title-denied`, `batch-empty`) that surfaces in the xferlog and CCS vocabulary.
5. **Receipt:** The dispatcher hands the convergence layer a per-job receipt: `id`, `src`, `cmd`, `grade`, `status` (`delivered`/`duplicate`/`expired`/`rejected`, with `reason`), size, duration, the §3.1 flag echoes, the link-attested sender, and — for `cmd=lxm` jobs (§9.1) — the unsealed paper contents (`title`, `source` hash, plaintext content), so hosts whose policy store lives above the dispatcher can apply the same verified operations themselves.
6. **Commit:** Create `seen/<sha256>`, remove the `.rrcp` file from `rx/`, and emit `REPORT_DELIVERY` (`cmd=rrcp-report`) if `report-deliv` is set.
7. **Accounting (`state/xferlog`):** Append a single audit line recording `timestamp peer bytes duration_ms bearer grade cmd status`.

## 6. Phase 1 Workload: Bidirectional Folder Sync (`sync-*`)

Folder Sync synchronizes named directory shares (e.g. `share=notes`, `share=rngit-lilleoe`) across nodes using flat sorted manifests, per-node version vectors, and atomic file replacement.

### 6.1 Share Configuration & Index (`/sys/spool/rrcp/state/sync-<share>.ndb`)

Each synced share maintains a plain-text ndb index sorted lexicographically by relative path:

```text
share=notes
root=/notes
node=tdeck
seq=42
max_file_bytes=65536
ignore=.* *.tmp *.sync-conflict-*

path=gear/anchor-watch.md sha256=9a1f... mtime=1795679000 size=1420 ver=tdeck:12,lilleoe:8 deleted=0
path=logbook/2026-11-26.md sha256=3c8b... mtime=1795679410 size=2890 ver=tdeck:13,lilleoe:8 deleted=0
```

- **Version Vectors (`ver`):** Comma-separated `<node>:<counter>` pairs tracking causal edit history per file.
- **Tombstones (`deleted=1`):** Deleted files remain in the index with `deleted=1` and an incremented version counter for 42 days (3,628,800 s) so offline nodes propagate deletions reliably before garbage collection.
- **Host Coexistence (Syncthing / Obsidian):** Outbound scanners MUST ignore `.syncthing.*.tmp`, `.stfolder`, and `.stversions`. Inbound writers MUST stage files to `<root>/.rrcp-tmp/<id>` and execute atomic `rename()` so external watchers never observe partial files.

### 6.2 Sync Protocol Verbs (`cmd`)

1. **`sync-manifest` (Grade A — State Exchange):** Sent when a node detects local edits or requests synchronization. Payload contains the sender's sorted index lines (`path`, `sha256`, `size`, `ver`, `deleted`). The receiver compares each incoming entry's `ver` vector against its local index:
   - **Remote strictly newer:** Receiver adds `path` to a pull list.
   - **Local strictly newer:** Receiver queues `path` into an outbound `sync-delta` batch.
   - **Concurrent modification** (incomparable version vectors): Receiver flags a conflict! If a newer version arrives, the loser is preserved atomically using Syncthing-compatible naming:

     ```text
     <stem>.sync-conflict-<YYYYMMDD>-<HHMMSS>-<node>.<ext>
     ```

2. **`sync-pull` (Grade A — Request Specific Files):** Sent in response to `sync-manifest` when the receiver needs missing or updated files. Payload is a newline-delimited list of relative `path` entries.
3. **`sync-delta` (Grade G — Packed File Batch):** Carries one or more updated files and deletion tombstones in a single `rnews`-inspired binary/text stream so dozens of small Markdown notes transfer in one Reticulum Resource:

   ```text
   #! rncp-file 1420 path=gear/anchor-watch.md sha256=9a1f... mtime=1795679000 ver=tdeck:12,lilleoe:8
   <1420 raw bytes of gear/anchor-watch.md>
   #! rncp-del path=old-draft.md mtime=1795679500 ver=tdeck:14,lilleoe:8
   ```

   Because every `#! rncp-file <byte-length>` header declares exact payload byte length, the receiver parses and extracts files in a single streaming pass with zero escaping or Base64 overhead, verifying each file's `sha256` before atomic `rename()` into `<root>/<path>`.

## 7. Control & Status Interface (`/sys/rrcp`)

To allow Uxn ROMs (such as `rrstat.rom` or `rngit.rom`) to inspect queue state and trigger syncs without touching raw spool files, the host exposes two synthetic files.

### 7.1 `/sys/rrcp/status` (Read-Only ndb Snapshot)

```text
link=lora state=up max_grade=A peer=lille-oe
tx_count=3 tx_bytes=4820 custody_count=1
job=019a4f12 grade=G cmd=sync-delta share=notes bytes=4310 state=waiting-grade
job=019a4f15 grade=A cmd=sync-manifest share=notes bytes=510 state=queued
```

### 7.2 `/sys/rrcp/ctl` (Write-Only Control Commands)

- `sync <share>\n` — Scan `<share>` immediately and queue `sync-manifest` / `sync-delta`.
- `kick\n` — Wake transport CLA immediately to drain eligible `tx/` jobs.
- `grade <job_id> <new_grade>\n` — Promote or demote a queued job (e.g. `grade 019a4f12 A` to force a G-grade note delta over LoRa).
- `cancel <job_id>\n` — Remove a queued job from `tx/` or `custody/`.

## 8. Security & Embedded Resource Bounds

- **Path Traversal Guard:** `sync-delta` handlers MUST reject any path starting with `/`, containing `..` path segments, or resolving outside the share's configured root after symlink resolution.
- **Dacar Scope Enforcement:** A Dacar capability token for folder sync MUST specify both the share name and permitted direction (e.g. `scope=rrcp:sync:notes:rw` vs. `scope=rrcp:sync:books:ro`). Read-only shares MUST reject incoming `sync-delta` writes.
- **Policy-Traffic Scoping (§9):** A Dacar capability token for `cmd=lxm` jobs MUST grant `execute` on `rrcp:cmd:lxm` (the same convention as every remote-execution command) and is always independent of the signature inside the seal (§9.2): authorizing spool injection never authorizes a grant, and holding a grant never bypasses spool authorization. A courier that only carries jobs between nodes needs no grant at all.
- **ESP32-S3 Memory Footprint:** Streaming `#! rncp-file <bytes>` extraction requires only a 512-byte line buffer and a 1,024-byte copy buffer, enabling multi-megabyte folder syncs on microcontrollers with less than 64 KiB free heap.

## 9. Phase 2 Workload: Grant & Policy Sync (`cmd=lxm`)

RRCP carries Dacar capability operations — grants, revocations, and trust anchors — as sealed LXMF Paper Messages riding the spool, giving a node's Dacar store the same delay-tolerant convergence the Folder Sync workload gives user files. Policy follows the user across bearers the policy plane's own transports cannot reach: RFed broadcast and direct LXMF require RNS reachability, while a sealed paper job rides any §4 convergence layer, including sneakernet mounts and air-gapped optical transfer.

The payload carried is always the Dacar §5.3 Delta — self-addressed (issuer hash), self-timed (HLC), and self-signed — never the store artifact. The store (host-versioned JSON or equivalent) is a node-local concern and MUST NOT cross the spool: syncing snapshots would turn LWW merges into file-level `.sync-conflict-*` accidents, while operations merge idempotently by HLC (LWW) and are safe to replay, reorder, and re-deliver.

### 9.1 The `lxm` Handler

`cmd=lxm` is a generic sealed-payload delivery handler. The envelope payload is a sealed LXMF Paper Message (upstream format, `proto=lxmf-paper role=seal`) addressed to the receiving node's `lxmf.delivery` destination hash. The handler:

1. **Unseal:** Decrypt via the local factotum (`proto=lxmf-paper role=unseal`). Unsealing failure is a rejected job (`rejected=<id>:unseal-failed` in the CCS/report vocabulary, §4.2, §3.1), never a silent drop.
2. **Title dispatch:** Dispatch the plaintext LXMF payload by title:
   - `dacar/sync/delta` — a single Dacar §5.3 Delta; feed through Dacar verify-on-ingest and merge into the local store's LWW-Element-Set.
   - `dacar/sync/batch` — a MessagePack array of Delta payloads; every element MUST be verified and applied individually, invalid ones dropped alone, never all-or-nothing (Dacar SPEC §11.2.4).
   - Any other title — local policy decides; receivers MAY reject with `rejected=<id>:title-denied`.

   Every unsealed `cmd=lxm` job also surfaces its contents on the §5 receipt (`title`, `source`, plaintext content), independent of whether the receiver's dispatcher runs an integrated Dacar policy: hosts whose policy store lives above the dispatcher (e.g. a graph-owned Dacar store) apply the same verified operations there, and hosts with an integrated dispatcher merge them into the dispatcher's own policy. Both consumers process identical LWW-Element-Set operations, so applying twice is idempotent and the stores converge.
3. **Commit:** The normal §5 commit path applies (`seen/`, report, xferlog). The store persists after every accepted grant, before the envelope is deleted.

### 9.2 Trust Boundaries

Two independent questions MUST NOT be conflated:

- The envelope's `cap` token (§3.1) answers *"may this sender inject a paper job into my spool"* — verified by the §5 dispatcher against the sender's Dacar authority for the `rrcp:cmd:lxm` object with the `execute` relation (the remote-execution command convention).
- The signature inside the seal (and the Delta's own signature beneath it) answers *"is this grant real"* — resolved by Dacar verify-on-ingest against the store's trust anchors. The Delta's issuer signature is the sole authority on the grant; transport-layer identities (link attestation, paper-message sender) never re-sign or substitute for it.

The plaintext payload shape is identical to what arrives via RFed or direct LXMF (Dacar SPEC §11): one Delta format, three transports. A sealed batch is pure packing (Dacar §11.2.4) and adds no trust or ordering.

### 9.3 Grade & TTL Policy

| Traffic | Grade | Envelope `ttl` |
|---------|-------|----------------|
| Revocations | `0` (flash) | ≥ Dacar intake horizon `H` |
| Bootstrap (trust anchors, namespace salt) | `A` (priority) | ≥ `H` |
| Grants and ordinary policy deltas | `G` (normal) | ≥ `H` |

Envelope TTL and Dacar's HLC intake horizon are different clocks but MUST be sized compatibly: an expired envelope is deleted (§3.1), so a policy job's `ttl` MUST be at least as long as the slowest receiver's configured intake horizon `H` — Dacar SPEC §11.3 recommends 365 days for air-gapped and sneakernet-class transports. A revocation whose envelope expires before it merges is a partition penalty, not a security event.

Sealed packets are single-use (ephemeral X25519 key agreement), so a replayed job fails unsealing or deduplicates on `seen/` (§5); either way it costs the receiver nothing beyond Dacar's verify-on-ingest ordering (§9 of the Dacar SPEC). The `xferlog` records the bearer per job, so every grant's custody trail — which stick, which courier, which link — stays auditable.

### 9.4 Fail-Closed Bootstrap

A receiver with no policy state fails closed: every `cap` verification (§5 step 3) and every Delta ingest is rejected until the store holds at least one trust anchor. The initial anchor set — and the spool's namespace salt where the deployment uses one — is therefore a local provisioning act: written to the spool's `state/` by a provisioning tool, or carried on the sneakernet mount itself (§4.3), never received as unsealed network traffic. Once anchors exist, subsequent grant state converges via sealed `cmd=lxm` jobs like any other policy traffic.

### 9.5 Deliberate Non-Goals

- **No RRCP-mediated enforcement.** Store-and-forward gives eventual consistency only; a revocation in transit is a partition penalty. Enforcement-critical and destructive operations still require Dacar's synchronous Challenge over an RNS Link (Dacar SPEC §8) and MUST NOT ride RRCP.
- **No policy-plane routing.** The spool carries sealed payloads opaquely; RRCP never parses titles beyond the `cmd=lxm` boundary, and the Dacar topic/namespace isolation (Dacar SPEC §11.1) remains the operator's concern.
