# RRCP Workload Profile: Content Sync (`content-*`)

- **Profile version:** 0.1.0-draft
- **Status:** Draft specification
- **Registry reference:** SPEC.md §10 (draft profile)
- **License:** CC0 1.0 Universal (Public Domain Dedication)

Content Sync carries periodically-fetched external material — RSS/Atom feed entries, sanitized web articles, weather forecasts, tide tables, and hazard alerts — from an internet-connected **content gateway** to RRCP **content clients** that never speak HTTP themselves.

The split between the two roles is deliberate and asymmetric:

- **Content gateways fetch proactively.** A gateway holds the subscriptions (feed lists, weather grids, hazard-alert feeds, tide stations), polls them on its own schedule (cron, systemd timers, or a long-lived poller), applies the profile's deduplication and conditional-fetch rules, and lands every result in its canonical content store *before* any client asks. Nothing on the gateway's sync path waits on the internet: when a client connects — over any bearer, minutes or weeks after the fetch — the answer is already in the spool.
- **Content clients stay reactive.** A client never opens an external connection and never polls upstream. Its ROMs read locally materialized plain-text views; its host graph drains profile jobs over Reticulum at link speed. A client "fetch" is always a spool fetch.

Two classes of movement connect the roles, and both ride the same §2–§5 machinery:

1. **Provisioned flow (gateway → client, unsolicited):** the gateway pushes new revisions, events, and items as their retention classes dictate (§4.1). This is the default path — it is what makes content ready when the client drains the spool.
2. **Requested flow (client → gateway):** a client MAY enqueue a *request* — `content-fetch` for a specific URL (a user tapped a link), `content-pull` to catch up after downtime. The gateway fulfills it asynchronously (§4.3); the response travels back as ordinary spool jobs like everything else. A request is an enqueue, never a live HTTP call on the client: a ROM enqueuing a `content-fetch` job renders `Queued via spool`, not a spinner.

This document is normative. The protocol core it builds on — spool, envelope wire format, transport, dispatcher, retention classes — is specified in `SPEC.md` §2–§5, §7, §10. It shares the mail profile's lineage: graded spool so bulk never starves urgent traffic, `#!`-delimited batching (the `#! rncp-file <len>` convention of profiles/file-sync.md §6.2), idempotent replays, and profile-owned payload semantics.

## Profile registration

| Field | Value |
|-------|-------|
| Commands | `content-sync`, `content-pull`, `content-fetch`, `content-pin`, `content-unpin` |
| Payload format | Profile-owned: `#!`-delimited batch streams of slot/event/item/pool records and ndb index lines (below); RRCP treats them as opaque |
| Grade mapping | `content-sync` → grade by record class: hazard events `0` (flash) or `A` (priority) per severity (§5), all other records `G` (normal); large article payloads ride `W` (bulk, custody) — `content-sync`/`content-pull`/`content-fetch` control jobs themselves `A`; `content-pin`/`content-unpin` → `G` |
| Dacar scopes | `rrcp:content:<collection>` — `read` (sync, pull, pin), `write` (none: only the gateway writes), `execute` (`content-fetch`) |
| Rejection vocabulary | `unknown-slot`, `unknown-object`, `pool-exhausted`, `fetch-denied`, `url-unsafe`, `cursor-invalid` (plus `fetch-failed` as a post-custody report reason, §4.3) |

## 1 Canonical Content Store (`/sys/spool/content/`)

The gateway maintains one crash-safe, plain-text canonical content store beside its spool. The spool queues (`/sys/spool/rrcp/`) carry *jobs*; this store carries the *objects* jobs deliver. Store paths are gateway-local state; clients never mount them — they receive materialized records in profile jobs (§4) and write their own plain-text views (a Volvelle deployment, for example, renders Maildirs and TSV tables in each ROM's working root; see `docs/reader.md` in the volvelle repository).

```text
/sys/spool/content/
├── slots/<name>.ndb            # replace: one file per slot, rev= counter inside
├── events/<event-id>.ndb       # ttl: one record per canonical upstream event
├── items/<slot>/<n>.ndb        # append: the slot's retained item log
├── web/<url_hash>/             # content-addressed article pool (§3)
│   ├── meta.ndb
│   └── body.md
└── state/
    ├── cursors.ndb             # per-slot monotonic cursors (head position)
    ├── dedup/<slot>.ndb        # seen item identities for append-class slots
    ├── refs.tsv                # web/ reference counts (§3.4)
    └── pinned.tsv              # client-pinned objects (GC exemption, §3.4)
```

- **`slots/`** — replace-class state: `weather` (forecast summary), `tides-<station>` (tide tables), `feed-<slug>` (a feed's *index*: the item list — title, canonical link, GUID hash, published timestamp — never article bodies). One file per slot, `rev=<n>` inside, overwritten in place on every update.
- **`events/`** — ttl-class records: one file per canonical upstream event ID (e.g. a GDACS event ID), fields including `source`, `severity`, `area`, `issued_at`, `expires_at`, `updated_at`, and the human-readable body. Updates overwrite; the gateway prunes expired records before enqueueing (SPEC §2.3).
- **`items/`** — append-class logs: the retained entry stream of an append-class slot (feed articles' *bodies live in the pool*, §3 — an item record carries only the index row plus its pool reference). Each slot carries its own **retention policy** in the slot record (§2.1), so "keep every item until the user has read it" and "keep only the latest handful" coexist under one class.
- **`web/`** — the shared content-addressed article pool. Multiple feeds and slots referencing the same canonical URL resolve to one stored object; upstream article updates overwrite that one object in place and bump its revision (§3).
- **`state/`** — cursors, dedup sets, reference counts, and pins: gateway-local bookkeeping, never delivered.

## 2 Retention-Class Assignment

Every object the profile moves belongs to exactly one class (SPEC §2.3):

| Object | Class | Key | Producer rule |
|---|---|---|---|
| Weather forecast, tide table | `replace` | slot name | Overwrite in place, bump `rev`; clients re-read the single latest revision |
| Feed index (per-feed item list) | `replace` | slot name | Overwrite in place, bump `rev` |
| Hazard alert (GDACS, meteorological warning) | `ttl` | canonical event ID | Overwrite on update; prune expired/downgraded before enqueue; high severity may escalate to priority push (§5) |
| Feed entry | `append` | normalized GUID/link hash | Dedup before enqueue; per-slot cursor; catch-up cap on pull (§4.2) |
| Web article (pool object) | `replace` | canonical URL hash | Overwrite the single object in place, bump object `rev` (§3.2) |

### 2.1 Per-slot retention policy (append-class slots)

Retention within an append-class slot is a **per-slot policy**, carried in the slot record and chosen by the subscriber — a news headline stream and a long-form essay feed want different lifetimes:

| Policy | Meaning | Gateway rule | Client rule |
|---|---|---|---|
| `retention=read` (default) | Items stay until the user has read them, like fetched web articles. | Keep every deduplicated item across the slot's catch-up horizon (default 30 days), so a rejoining device can still catch up what it has not yet seen. | Keep items until the user marks them read; read items GC per the client's own retention grace (recommended 5 days), unread past the catch-up horizon expire. |
| `retention=latest` (`keep=<n>`, default 5) | A rolling window of the freshest items only — nobody cares about yesterday's headlines. | Prune the retained item log to the newest `keep` items **before enqueueing**: items falling out of the window are never synced; the dedup set retains their identities at least one sync-latency longer so a reappearing entry is never re-delivered. | Keep the newest `keep` unread items; older unreads expire without user action; read items GC per the client's grace. |

The policy changes only how far *back* the retained log reaches — deduplication identity, cursor semantics, and the catch-up cap (§4.2) are unchanged. For a `latest` slot the effective catch-up window is the retention window itself: a device offline for a week rejoining a `latest keep=5` feed receives the newest 5 items and a `window_start` cursor saying so (§4.2), never 100 stale headlines. Policies are per-slot by construction: the same gateway serves both shapes to different subscriptions of the same feed content.

## 3 Web Article Pool & Feed-Index Separation

### 3.1 Index/pool separation

Feed indices (`replace` slots) and article payloads are stored separately by design:

- An index slot row names the pool object it references: `guid_hash=<16-hex> url_hash=<16-hex> title=... published=<unix-ts>`.
- The pool object carries the article body once, whatever number of feeds referenced it or how many days it appeared. Two feeds carrying the same story — or one story appearing across a multi-day feed window — store one object.
- Index slots stay small (a few hundred entries × ~120 bytes), so a `replace` sync of a full feed subscription list costs kilobytes even when the pooled articles total megabytes. Bodies sync on demand (§4.2) or opportunistically at bulk grade.

### 3.2 Canonical URL identity & conditional fetching

The pool keys objects by canonical URL hash. Before hashing, the gateway normalizes every URL:

- Lowercase scheme and host; strip the `#fragment`.
- Strip known tracking query parameters (`utm_*`, `fbclid`, `gclid`, `mc_cid`, `mc_eid`) and otherwise-empty queries.
- Resolve redirect chains (bounded; the final 200 URL is canonical).
- Hash with the deployment's canonical-URL hash (the Volvelle convention: 64-bit FNV-1a rendered as 16 lowercase hex — the same `<url_hash>` its devices index in `var/cache/url.tsv`).

Fetchers MUST use conditional HTTP against upstream: `ETag`/`If-None-Match` and `Last-Modified`/`If-Modified-Since` are stored in `web/<url_hash>/meta.ndb`, and an upstream `304 Not Modified` re-verifies the object *without* re-fetching or re-syncing anything. When the upstream object genuinely changes (new `ETag`, or a content hash differing after a forced refetch), the gateway overwrites `web/<url_hash>/body.md` in place, recomputes its payload digest, and increments the object's `rev` — never creating a second object. Feed indices referencing the object keep their row; the pool update alone carries the revision.

### 3.3 Pool object record (`web/<url_hash>/meta.ndb`)

```text
url_hash=1a2b3c4d5e6f7a8b
canonical_url=https://example.com/marine/yanmar-cooling
source_url=https://example.com/marine/yanmar-cooling?utm_source=hn
fetched_url=https://web.archive.org/web/20210514081200id_/https://example.com/marine/yanmar-cooling
rev=3
etag="9a1f..."
last_modified=Wed, 14 May 2025 08:12:00 GMT
payload_sha256=e3b0c44298fc1c14...
published=1631583120
updated=1795679410
refcount=2
pinned=0
kind=article
```

### 3.4 Reference counting & garbage collection

Pool objects are reference-counted so `/sys/spool/content/web/` stays bounded on both gateway and clients:

- **References:** every active feed-index slot row and every read-later/clipping materialization that points at a pool object counts as one reference; the gateway recomputes `refs.tsv` counts after every index or materialization change (an atomic rebuild, like the file-sync index).
- **Pins:** a client MAY pin an object (`content-pin`, §4.4) — a user bookmark — exempting it from GC on both ends. Unpinning restores ordinary refcount rules.
- **GC (gateway):** after every sync batch and on a slow janitor tick, objects with `refcount=0` and `pinned=0` past a grace window (default 7 days) are deleted; their index rows were already pruned by the owning slot's own retention.
- **GC (client):** the client's host graph applies the same rule to its materialized copies of pool objects — no unreferenced, unpinned payload may outlive its index view. A client that has fallen out of every referencing slot learns this from the next `content-sync` batch, which always enumerates the references it will retain (§4.1); objects absent from every received batch past the grace window are local-garbage even if the gateway never says so.

## 4 Protocol Verbs (`cmd`)

### 4.1 `content-sync` — Provisioned Delivery (grade per class)

Gateway → client, unsolicited or replying to `content-pull`. Payload is a `#!`-delimited batch stream (the profiles/file-sync.md §6.2 convention), one block per record, plus a trailing reference manifest for the classes that need it:

```text
#! slot <byte-length> name=weather rev=41 sha256=<hex>
<slot ndb bytes>
#! event <byte-length> id=gdacs-2026-12408 expires_at=1796280000 sha256=<hex>
<event ndb bytes>
#! item <byte-length> slot=feed-xkcd cursor=1042 guid_hash=9f01... url_hash=1a2b3c4d5e6f7a8b sha256=<hex>
<index row ndb bytes>
#! article <byte-length> url_hash=1a2b3c4d5e6f7a8b rev=3 sha256=<hex>
<article Markdown bytes>
refs=feed-xkcd:1a2b3c4d5e6f7a8b feed-maritime:1a2b3c4d5e6f7a8b
```

- `slot` blocks deliver whole replace-class snapshots (`rev=` is authoritative; the receiver compares against its stored `rev` and ignores older).
- `event` blocks deliver ttl-class records; `expires_at` rides the envelope's `ttl` so an undelivered batch expires like any job (SPEC §2.3).
- `item` blocks deliver append-class rows; `cursor=` is the slot's monotonic position. Bodies are not repeated per item — they live in `article` blocks addressed by `url_hash`.
- `refs=` enumerates the batch's retained pool references (§3.4) — newline-continued `<slot>:<url_hash>` pairs; the receiver reconciles its local refcounts against it.
- A `slot` snapshot for a feed index without its `article` blocks is complete and renderable: indices and bodies decouple so a metered link syncs headlines first (the same partial-delivery discipline as the mail profile).

### 4.2 `content-pull` — Catch-Up Request (A)

Client → gateway: 0-byte payload, `args slot=<name> [since=<cursor>] [cap=<n>] [bodies=0|1]`. The gateway replies with `content-sync` (`in-reply-to`, SPEC §10.2), delivering from the client's cursor (or slot head if `since` is absent or behind the retention horizon) up to `cap` items (default 50), then the current slot snapshot. When the requested window extends past the gateway's retention horizon, the reply starts at the horizon and marks `window_start=<cursor>` so the client knows what it never received; `bodies=1` requests article blocks inline, otherwise indices only.

### 4.3 `content-fetch` — Requested Fetch (A, the reactive exception)

Client → gateway: 0-byte payload, `args url=<normalized-canonical> kind=article|image|book`. This is the profile's demand-driven path — the user tapped an uncached link (or a ROM wrote a fetch request via its working-root spool; a Volvelle deployment writes `spool/out/fetch/<seq>.msg` jobs, `docs/reader.md` §9.1):

- The gateway verifies its Dacar `execute` grant (SPEC §5 step 3), then runs its ordinary §3.2 fetch pipeline (staging through cache-negotiation, quality gates, and pool identity). The result lands in the store and syncs to the requesting client — and to every other client sharing the collection — through ordinary `content-sync` delivery, grade-`G`/`W` like everything else.
- Fulfillment is asynchronous and MAY wait for the gateway's next fetch window; the client holds a `PENDING` marker and renders queue state, never immediacy. Failure surfaces as an ordinary `rrcp-report` (`reason=fetch-failed`) or a tombstone-class `event` (e.g. dead link), never a silent drop.
- Requested URLs are subject to the §6 SSRF guard before any gateway connection is opened.

### 4.4 `content-pin` / `content-unpin` — GC Exemption (G)

Client → gateway: 0-byte payload, `args url_hash=<16-hex>`. Pins (or unpins) a pool object for this client, writing `state/pinned.tsv`. Pins ride at grade `G` and are idempotent. A pinned object survives gateway GC (§3.4) even when unreferenced.

## 5 Grades, TTL & Priority Push

| Traffic | Grade | Recommended `ttl` |
|---|---|---|
| `content-sync` batch (indices, items, slot snapshots) | `G` (normal) | 30 days |
| `content-sync` article blocks | `G`, or `W` (bulk, custody) above the bearer's comfort (default > 64 KiB) | 30 days |
| `content-sync` hazard events, high severity (e.g. GDACS Orange/Red) | `0` (flash) — immediate priority push over every bearer, including LoRa | matches `expires_at` (capped at 7 days) |
| `content-sync` hazard events, lower severity | `A` (priority) | matches `expires_at` |
| `content-pull`, `content-fetch` | `A` (priority) | 1 day (control jobs) |
| `content-pin` / `content-unpin` | `G` (normal) | 30 days |

- **Link-aware delivery:** hazard events at flash/priority grade enqueue immediately and drain on any bearer that accepts their grade (SPEC §4.1); the bulk classes wait in gateway custody for unmetered windows like every other `W` payload. A deployment MAY additionally mirror a high-severity event into its platform alert channel (Volvelle: the `volvelle.notify` producer, `docs/comms.md` §7) so the event surfaces in the same urgency normalization as every other alert.
- **Catch-up cap:** `content-pull`'s `cap` (default 50) bounds post-downtime backlog on every bearer class; gateways SHOULD also cap unsolicited push batches per link window (recommended ≤ 100 items or ≤ 256 KiB per batch, whichever first).
- These grades are the profile default; per-exchange escalation (SPEC §8, profiles/mail.md §8) applies unchanged.

## 6 Security & Resource Bounds

The content-specific members of SPEC.md §8, normative for this profile:

- **Dacar scope per collection:** a cap authorizes one `rrcp:content:<collection>` relation set (e.g. `rrcp:content:feeds`, `rrcp:content:weather`, `rrcp:content:hazards`); the dispatcher rejects cross-collection jobs at the cap check. Only the gateway holds `write`; clients hold `read` (and `execute` for `content-fetch`).
- **SSRF guard (mandatory):** before opening any connection for a requested URL, the gateway MUST resolve the host and refuse loopback, link-local, RFC 1918, ULA, and multicast ranges (and refuse any non-`http(s)`/`gemini` scheme), so a mesh peer can never turn the gateway into a port scanner of its own network. Refusals report `url-unsafe`.
- **Ingest bounds:** receivers refuse jobs exceeding the SPEC §8 ingest bound; a single `article` block above the receiver's per-object limit (recommended 2 MiB) is dropped with `pool-exhausted` — its index row may still apply.
- **No credentials on the spool:** subscription credentials (feed tokens, API keys) are gateway-local configuration and MUST NOT appear in envelope args or payloads; the spool carries fetched content only.
- **Structural-only interpretation:** the profile's handlers parse slot/event/item record structure; they never reinterpret payload semantics beyond the class contract. Rendered views (Markdown bodies, dithered images) are client-side materializations of verified pool objects.
- **Plaintext custody:** a gateway is a plaintext custody point by design (profiles/mail.md §1.5 applies); operators grant `rrcp:content:*` only to nodes they trust with the collections' contents.

## 7 Scheduling Defaults (informative)

Cadences are gateway-local policy; these are the reference defaults:

| Source | Cadence | Class | Notes |
|---|---|---|---|
| GDACS / hazard feeds | 10 min | `ttl` | Immediate priority push on Orange/Red (§5) |
| Weather forecast APIs | 6 h | `replace` | Slot refresh; stale rendering is client-side (`utility.md` §7.9 staleness) |
| Tide stations | daily | `replace` | One slot per station |
| RSS/Atom feeds | 2 h, per-feed override | `append` + index `replace` | Conditional GET (§3.2); dedup by GUID/link hash; per-slot retention policy (§2.1 — `read` default, `latest`/`keep` rolling window) overrides the catch-up horizon per feed |
| Web article refetch | on `content-fetch` or upstream change | `replace` | ETag/Last-Modified verified before any refetch |

Off-schedule fetches honor bearer policy like every other grade: a metered gateway batches cheap polls and defers bulk article fetches to unmetered windows; scheduling is never a license to burn a satellite link.
