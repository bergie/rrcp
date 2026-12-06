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

### Workload Profiles

RRCP's core (§2–§5, §7) is deliberately application-agnostic: it transports opaque payloads and enforces capabilities, never learning what any particular workload means. Workload semantics live in **profiles** — normative companion documents registered in the §10 registry — each defining its commands, payload format, grade/TTL mapping, and Dacar scope convention without growing this specification. The shipped profiles are Folder Sync (§6) and Grant & Policy Sync (§9); Mail retrieval & delivery is specified as a draft profile ([profiles/mail.md](profiles/mail.md)); Signal K history queries and OPDS book retrieval are registered as proposed, awaiting their own profile documents.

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

The spool directories above hold *jobs*. Workload profiles that synchronize *state objects* rather than one-shot transfers classify those objects into the retention classes of §2.3; the classes govern what a profile stores in its own profile-owned storage (a gateway's canonical content store, e.g. `profiles/content-sync.md` §1) and how jobs move it — never the layout of the RRCP spool itself.

### 2.2 Standard Priority Grades

| Grade | Class | Typical Bearer Policy | Intended Workloads |
|-------|-------|-----------------------|--------------------|
| `0` | Flash | All bearers (incl. Satellite / LoRa) | Distress/SOS, safety alarms, capability revocations (§9), custody ACKs |
| `A` | Priority | LoRa, BLE, Cellular, Wi-Fi | LXMF messages, sync-manifest / sync-pull triggers, NomadNet page requests |
| `G` | Normal | BLE, Metered Satellite, Cellular, Wi-Fi | Folder sync deltas (`sync-delta`), rngit commits, kosync progress |
| `W` | Bulk | Unmetered Wi-Fi / Cheap Cellular | Wallabag/RSS `rnews` batches, pre-split EPUB bundles, media attachments |

### 2.3 Retention & Deduplication Classes

A spool exists so that intermittent links never lose data and never accumulate stale backlogs. Beyond envelope `ttl` (§3.1) and replay protection (`seen/`, §5), workload profiles that synchronize **state objects** rather than one-shot transfers classify each object into one of three retention classes. The classes are generic spool semantics — any profile may use them — and each maps onto machinery the core already provides. Class semantics are transport-invisible: envelopes carry the class and its keys as profile-defined `args` (`class=`, `key=`, `rev=`, `expires=`, `cursor=`), validated by the profile's handlers (§10).

| Class | Semantics | Sync after prolonged downtime | Typical objects |
|-------|-----------|-------------------------------|-----------------|
| `replace` | **Latest-wins state.** Only the newest snapshot matters. The producer stores the object at one fixed, deterministic key and every update overwrites it in place, bumping a monotonic revision counter (`rev`). | The client downloads only the single latest revision — a 30-day absence downloads one snapshot, not 30. | Weather forecasts, tide tables, feed indices, mailbox snapshots |
| `ttl` | **Time-bounded active events.** Keyed by a canonical event ID with an explicit `expires_at` timestamp; updates overwrite the existing record in place. Expired or downgraded events are pruned — or tombstoned — by the producer before they ever sync. | The client receives only currently-valid events; staleness is never transported. | Hazard alerts, delivery failures, presence announcements |
| `append` | **Cursor-deduplicated log.** A time-ordered stream of past-but-still-valid items. The producer deduplicates by a canonical item identity (normalized GUID, link hash, or Message-ID) and consumers track a per-slot cursor. | A configurable catch-up window/cap bounds how far behind a reconnecting client may run; a long-absent client resumes at a defined point instead of drowning in backlog. | Feed entries, mailbox deliveries, commit streams |

Normative rules shared by all three:

- A `replace` producer MUST deliver the latest revision only. A client holding `rev=N-1` and offered `rev=N` applies it in place; intermediate revisions are never queued and never transported.
- A `ttl` producer MUST prune records past `expires_at` (and SHOULD replace downgraded records with a terminal state rather than silently delete them, so the *fact* of the change propagates) before enqueueing. A `ttl` envelope that expires in transit behaves like any expired job (§3.1).
- An `append` producer MUST deduplicate by the class's canonical identity before enqueueing — its own `seen/`-equivalent — and MUST honor a catch-up cap: a pull from behind the retention horizon delivers from the client's cursor forward up to the cap, plus the window's starting cursor so the client knows what it missed.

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
4. **Allowlisted Handler Execution:** Dispatch `cmd` to the registered local handler (e.g. NoFlo subgraph or native C++ worker) — the built-in set covers the registered profile handlers (§6 sync verbs, §9 `lxm` sealed-payload delivery) and the §4.2 CCS and §3.1 report records. Arbitrary shell execution is forbidden. A handler may reject the job with a terminal reason (`unseal-failed`, `title-denied`, `batch-empty`) that surfaces in the xferlog and CCS vocabulary.
5. **Receipt:** The dispatcher hands the convergence layer a per-job receipt: `id`, `src`, `cmd`, `grade`, `status` (`delivered`/`duplicate`/`expired`/`rejected`, with `reason`), size, duration, the §3.1 flag echoes, the link-attested sender, and — for `cmd=lxm` jobs (§9.1, [profiles/grant-sync.md](profiles/grant-sync.md)) — the unsealed paper contents (`title`, `source`, plaintext content), so hosts whose policy store lives above the dispatcher can apply the same verified operations themselves.
6. **Commit:** Create `seen/<sha256>`, remove the `.rrcp` file from `rx/`, and emit `REPORT_DELIVERY` (`cmd=rrcp-report`) if `report-deliv` is set.
7. **Accounting (`state/xferlog`):** Append a single audit line recording `timestamp peer bytes duration_ms bearer grade cmd status`.

## 6. Workload Profile: Bidirectional Folder Sync (`sync-*`)

Specified normatively in [`profiles/file-sync.md`](profiles/file-sync.md): bidirectional synchronization of named directory shares over flat sorted manifests, per-node version vectors, and atomic file replacement, using the `sync-manifest` / `sync-pull` / `sync-delta` verb loop.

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

- **Dacar Scope Enforcement:** Every job's Dacar capability token MUST authorize the sender for the job's `cmd` and `args` — evaluated by the §5 dispatcher against the receiver's policy before any handler runs. Remote-execution commands use the `rrcp:cmd:<name>` convention with the `execute` relation; workload profiles define their own scope conventions in their registration block (§10).
- **Ingest Bounds:** Receivers MUST refuse envelopes exceeding an implementation-defined ingest bound (16 MiB in the reference implementations) before parsing, so no peer can force a full read into constrained memory.
- **Payload Opacity:** The dispatcher verifies hashes and caps but never interprets payload semantics. Structural validation (path containment, schema checks) is the handler's job, defined per profile (§10).

## 9. Workload Profile: Grant & Policy Sync (`cmd=lxm`)

Specified normatively in [`profiles/grant-sync.md`](profiles/grant-sync.md): Dacar capability operations — grants, revocations, trust anchors — carried as sealed LXMF Paper Messages riding the spool, unsealed and dispatched by title into the receiver's policy store.

## 10. Workload Profile Model & Registry

The core specification is closed: new tool semantics NEVER add verbs, payload formats, or grade policies to §2–§8. Instead, a workload becomes a **profile** — a normative companion document registered here — that reuses the unchanging spool, envelope, transport, and dispatcher machinery. A receiver allowlists only the profiles it implements; an unsupported `cmd` is rejected with a terminal reason (§5 step 4), so a minimal MCU node carries the core plus its chosen profiles and nothing else.

### 10.1 What a Profile Document Must Define

Every profile document MUST contain a registration block with exactly these fields, and nothing outside it may alter core behavior:

| Field | Meaning |
|-------|----------|
| Commands | The `cmd` token(s) the profile registers (§3.1). Each must be a lowercase hyphenated token unique across the registry. |
| Payload format | Profile-owned. RRCP treats profile payloads as opaque bytes; the profile owns all structure, encoding, and validation. |
| Grade mapping | How the profile's traffic maps onto the existing §2.2 grade ladder. Profiles MUST NOT introduce new grades. |
| Dacar scopes | The Dacar object namespace and relations the profile's `cap` tokens use (§8). Remote-execution commands use `rrcp:cmd:<name>` with `execute`. |
| Rejection vocabulary | Terminal rejection reasons the profile's handlers may emit, added to the xferlog/CCS vocabulary. |

### 10.2 Payload Opacity & Reply Routing

RRCP never parses profile payloads; the spool carries opaque payloads and enforces caps, and the dispatcher's contract with a handler is limited to §5 step 5's receipt fields — the grant-sync profile's no-policy-plane-routing rule (§9.5) generalized to every profile. A profile that needs query/response semantics defines its own payload shapes and uses the one generic reply convention RRCP provides:

- **Reply routing:** A handler answering a request enqueues a response envelope addressed to the request's `src` (the same rule the file-sync profile's replies already follow, §6), carrying `in-reply-to=<request job id>` as an `args` key. Replies ride the ordinary §2–§4 paths — no new machinery, and the request/response correlation is profile-visible but transport-invisible.

### 10.3 Registry

| Status | Profile | Document |
|--------|---------|----------|
| Shipped | Bidirectional Folder Sync (`sync-*`) | [`profiles/file-sync.md`](profiles/file-sync.md) |
| Shipped | Grant & Policy Sync (`cmd=lxm`) | [`profiles/grant-sync.md`](profiles/grant-sync.md) |
| Draft | Mail retrieval & delivery (`mail-*`) | [`profiles/mail.md`](profiles/mail.md) |
| Draft | Content Sync — feeds, web articles, weather, hazards (`content-*`) | [`profiles/content-sync.md`](profiles/content-sync.md) |
| Proposed | Signal K history queries | — (awaiting profile document) |
| Proposed | OPDS book query & retrieval | — (awaiting profile document) |

Proposed entries name an intent only; their semantics, payloads, and scopes are undefined until their own profile documents land. Proposing an entry in this table is not a specification act. A Draft entry has a profile document but awaits its first reference implementation; Shipped marks implemented profiles.
