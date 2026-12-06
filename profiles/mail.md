# RRCP Workload Profile: Mail Retrieval & Delivery (`mail-*`)

- **Profile version:** 0.1.0-draft
- **Status:** Draft specification
- **Registry reference:** SPEC.md §10 (draft profile)
- **License:** CC0 1.0 Universal (Public Domain Dedication)

The Mail profile gives delay-tolerant, grade-scheduled access to RFC 5322 email — IMAP/SMTP accounts and Winlink (WL2K) gateways alike — for mesh nodes (T-Deck-class handhelds, boat routers) that never speak IMAP, SMTP, or B2F themselves. The profile splits the classic mail client into two custody roles:

- **Mail gateways** are the only network-mail endpoints: a shore node terminating IMAP/SMTP (`IDLE`/`CONDSTORE`), or a boat node running a Winlink client (e.g. [`pat`](https://getpat.io/)) against the HF rig or telnet. Gateways hold account credentials, terminate TLS/radio sessions, and convert every upstream protocol to plain RFC 5322. Mail fetching is **periodic proactive work** — the gateway polls or listens upstream on its own schedule (IMAP `IDLE` where available, otherwise poll intervals; Winlink sessions per the boat's connectivity/propagation policy) and holds every result in its local mailboxes *before* any client asks, so a client's sync is a spool fetch at link speed, never a live upstream session. `mail-poll` (§7) is the client-triggered exception for an immediate session, not the default path.
- **Mail clients** are RRCP nodes: they exchange messages, flag operations, and snapshots through the spool, store canonical Maildir-style RFC 5322 files locally, and render — or explicitly fetch — deferred large parts.

Retention-class mapping (SPEC §2.3): `mail-list` snapshots are **replace**-class (one authoritative snapshot per mailbox, `seq`-counted — a rejoining client downloads one snapshot, not a backlog of pushes), deferred `mail-part` payloads are bulk custody riding the grade ladder, and `mail-flag` state operations are the client-side journal that keeps the projection honest. Unsent mail outlives gateways by design: clients never depend on a gateway being connected when they compose.

Bearer-aware grade scheduling expresses the custody policy: headers and text bodies ride `A` over any link; large attachments ride `W` and wait in gateway custody until an unmetered bearer window is active, or until the user explicitly promotes them.

This document is normative. The protocol core it builds on — spool, envelope wire format, transport, dispatcher — is specified in `SPEC.md` §2–§5, §7, §10. Its semantics descend directly from a decade of UUCP mail carriage: graded spool so bulk never starves mail, `#!`-delimited batching (the `#! rnews <len>` convention), smart-host bounce responsibility, and a universal local hand-off so no tool needs to learn the transport.

## Profile registration

| Field | Value |
|-------|-------|
| Commands | `mail-list`, `mail-get`, `mail-part`, `mail-send`, `mail-flag`, `mail-promote`, `mail-poll` |
| Payload format | Profile-owned: sorted ndb index lines, `#!`-delimited batch streams, plain RFC 5322 messages, raw part bytes, and 0-byte control payloads (§2–§7); RRCP treats them as opaque |
| Grade mapping | `mail-list`, `mail-get`, `mail-send`, `mail-promote`, `mail-poll` → `A` (priority); `mail-flag` → `G` (normal); deferred parts (`mail-part`) → `W` (bulk, custody) |
| Dacar scopes | `rrcp:mail:<account>` — `read` (list, get, promote), `write` (send, flag), `execute` (poll) |
| Rejection vocabulary | `unknown-account`, `unknown-message`, `mailbox-readonly`, `part-too-large`, `session-denied` (plus `send-failed` as a post-custody report reason, §5) |

## 1 Roles, Accounts & Message Identity

### 1.1 Gateways and clients

A **mail gateway** owns one or more accounts' network credentials and the upstream protocol sessions (IMAP `IDLE`/`CONDSTORE`, SMTP submission, Winlink client sessions). It projects upstream state into profile commands and applies profile commands upstream. A **mail client** holds no credentials and runs no mail protocols; its only mail interface is the spool.

### 1.2 Accounts

Every command carries `args account=<name>` — a gateway-configured name (`personal`, `work`, `winlink`). The Dacar object is `rrcp:mail:<name>`; a client's cap authorizes one relation set for one account (§10). An account's upstream type — IMAP, Winlink, or a [Sneakernet](https://sneakernet.eu/) bridge (§1.6) — is gateway-local configuration and never visible on the wire.

**Multi-tenant gateways:** the account is the tenant boundary. Each user gets their own account — own Dacar object, own maildir, own effective addresses per upstream (an IMAP login, a Sneakermail `mail.ini` maildir, a Winlink callsign) — so inbound traffic from every upstream lands in the owning account's storage by construction. Delivery to RRCP peers follows the account's `read` grants in the gateway's Dacar policy: pull flows reply to the requesting `src` (SPEC §10.2), and unsolicited `mail-list` pushes go to the peers holding `read` on that account. A cap on one account implies nothing about any other — the §5 dispatcher rejects cross-account jobs at the cap check; provisioning the per-user grants across the mesh is grant-sync's job (profiles/grant-sync.md).

### 1.3 Message identity

The RFC 5322 `Message-ID` is the correlation key across every command and mailbox. Gateways MUST guarantee one exists: when the upstream protocol lacks it (Winlink B2F, or a Sneakernet message's nonce/hash), the gateway synthesizes a stable Message-ID derived from the upstream message's own identifier, so flags and part references stay stable across re-delivery and bearer changes.

### 1.4 Mailboxes

`mailbox=<name>` is UTF-8, default `INBOX`. The mapping from profile mailbox names to IMAP mailboxes or local Maildir directories is gateway-local.

### 1.5 Plaintext trust boundary

The gateway terminates TLS (IMAP/SMTP) or the radio protocol and holds plaintext mail — the same custody role any user-owned shore/boat bridge has. The spool carries RFC 5322 in cleartext-structured but link-encrypted envelopes, inspectable at rest (SPEC §3). The Dacar cap is the entire sender-side authority: a gateway MUST NOT accept mail jobs from principals it has not granted — no open relay.

## 2 `mail-list` — Mailbox Snapshots (Grade A)

**Request:** client → gateway; `args account=personal [mailbox=INBOX] [since=<unix-ts>]`; 0-byte payload. **Reply:** `mail-list` with `in-reply-to=<request job id>` (SPEC §10.2), addressed back to the request's `src`, payload a sorted index:

```text
account=personal mailbox=INBOX seq=1042
msg=<20261201090000.8f2a@volvelle> state=new flags= date=1764567600 from=anna@example.fi to=bergie@iki.fi subject=Passage%20weather%20window size=18432 parts=text:4096,grib-tasman.grb:430080
msg=<20261201091000.77c1@volvelle> state=cur flags=\Seen date=1764568200 from=ops@example.fi to=bergie@iki.fi subject=Harbour%20fees size=2048 parts=text:2048
```

- Lines are sorted lexicographically by `msg`. The header line carries the account, mailbox, and a gateway-local monotonically increasing `seq` change counter.
- `state` is the gateway's projection of upstream folders: `new|cur|archive|sent`.
- `flags` carries the IMAP system flags present (`\Seen`, `\Flagged`, `\Answered`); empty when none.
- `parts` is a comma-separated `name:length` list; the text body is always named `text`.
- **Percent-encoding:** values containing space, `%`, non-ASCII, or control characters are percent-encoded (`%HH` over UTF-8 bytes), keeping lines whitespace-separated.
- **Push:** gateways SHOULD push unsolicited `mail-list` snapshots (no `in-reply-to`) whenever a mailbox changes, so a connected client converges without polling; clients treat them as authoritative, like Folder Sync manifests (profiles/file-sync.md §6.2).

## 3 `mail-get` — Message Bodies (A) and `mail-part` — Deferred Parts (W)

**`mail-get` request payload:** a newline-delimited list of `msg=<message-id>`; `args account=<name>`. **Reply:** `mail-get` with `in-reply-to`, payload a `#!`-delimited stream (the `#! rncp-file <byte-length>` convention of profiles/file-sync.md §6.2):

```text
#! mail-msg <byte-length> msg=<message-id> sha256=<hex>
<raw RFC 5322 bytes, oversized parts stubbed>
#! mail-part <byte-length> msg=<message-id> name=grib-tasman.grb sha256=<hex>
<raw part bytes>
```

Receivers parse the stream in a single pass with a line buffer, verifying each block's declared length and `sha256` — no Base64, no escaping.

- **Deferred-part stubbing:** any body part larger than the account's `part_defer_bytes` (default 16384) is never shipped in `mail-get`. In its place the shipped message carries a placeholder MIME part:

  ```text
  Content-Type: application/rrcp-deferred
  X-Rrcp-Part-Name: grib-tasman.grb
  X-Rrcp-Part-Size: 430080
  X-Rrcp-Part-Sha256: 9a1f...
  ```

  Renderers display `[<name> <size> — deferred]`. Stubbing is a purely structural view and lossless at the gateway: the original part remains intact in upstream storage and in custody for delivery.
- **`mail-part` (W, custody):** delivers exactly one deferred part per job (`args account= msg= name= in-reply-to=<triggering mail-get job id>`), recommended `flags=custody,report-deliv`. Gateways hold deferred parts in custody and release them when the *gateway's* next-hop bearer window is unmetered — the gateway judges the window, not the client, which is often asleep when broadband arrives (SPEC §4.2). One part per job keeps a 400 KB GRIB from queue-blocking the small PDFs behind it.
- Parts at or below the threshold are always embedded in `mail-get` bodies; `mail-part` never carries a part that would have fit.

## 4 `mail-promote` — On-Demand Fetch (0)

A user-triggered control job: 0-byte payload, `args account=<name> msg=<message-id> part=<name|sha256>`. On acceptance the gateway re-queues that part as a `mail-part` job at grade `A` — the same priority as ordinary message traffic, skipping the unmetered-window wait instead of the queue. Case-by-case escalation to `0` (e.g. an over-satellite GRIB fetch) is possible per §8. Promoting an already-shipped or unknown part is a no-op rejected with `unknown-message`. Consumer sketches call this `mail/promote` (volvelle `docs/comms.md` §3.3); on the wire it is `cmd=mail-promote`.

## 5 `mail-send` — Outbound Mail (A)

Payload: exactly one complete RFC 5322 message, at most `send_max_bytes` (default 65536, all parts included). Larger outbound mail MUST be composed and submitted on a full host; handlers MUST reject oversize with `part-too-large`.

- **Client:** enqueue the job; on custody CCS acceptance (SPEC §4.2), move the local draft to the account's `sent/` — a client-side convention. The upstream `Sent` copy is the gateway's job.
- **Gateway:** Dacar `write` verification → custody acceptance → submit via the account's MSA (SMTP submission, or the Winlink client's next/triggered session) → append to the upstream `Sent` mailbox.
- **Bounce invariant (the UUCP mailer-daemon rule):** every custody-accepted message is either delivered or bounced with a reason. Post-custody submission failure MUST surface as a `rrcp-report` with `reason=send-failed` addressed back to the client; gateways SHOULD also reflect the failure via an unsolicited `mail-list` push.
- Gateways MUST strip their own profile namespace (`X-Rrcp-*`) before submission; all other headers pass through untouched. Grade-relevant headers a composing UI may write (e.g. `X-Volvelle-Priority`) are client-local conventions consumed by the submission front-end at enqueue time — they never reach SMTP.

## 6 `mail-flag` — State Operations (G)

Payload: newline-delimited operations, applied individually — an invalid or unknown line is dropped alone, never all-or-nothing (the batch semantics of profiles/grant-sync.md §9.1):

```text
msg=<message-id> op=seen
msg=<message-id> op=unseen
msg=<message-id> op=archive
msg=<message-id> op=delete
msg=<message-id> op=move mailbox=Lists/rns
```

Operations: `seen`, `unseen`, `archive` (move to the account's configured archive mailbox), `delete`, `move` (requires `mailbox=`). All operations are idempotent; an unknown `msg` yields `unknown-message` for that line alone. Gateways project operations upstream (IMAP flag and folder updates; Winlink actions on the next session). Physical expunge is gateway policy — recommended: move to trash, expunge on a configured horizon, never on a single op.

## 7 `mail-poll` — Session Triggers (0)

A control job: 0-byte payload, `args account=winlink [rms=<callsign> [freq=<khz>]]`. Tells the gateway to run an account session *now*: an immediate IMAP fetch sweep, or a Winlink connect against the named RMS gateway (nearest/reachable-ranked when omitted). `mail-poll` is the profile's only physical actuator — it may key an HF transceiver — hence the `execute` relation and a strict policy rule: the gateway's own connectivity/safety policy (e.g. a boat router that keys the rig only in scheduled propagation windows, or never automatically) always wins. A refused poll is reported with `reason=session-denied`, never silently ignored. Consumer sketches call this `mail/winlink-sync`; on the wire it is `cmd=mail-poll`.

## 8 Grade, TTL & Custody Policy

| Traffic | Grade | Recommended `ttl` |
|---------|-------|-------------------|
| `mail-list`, `mail-get`, `mail-send`, `mail-promote`, `mail-poll` | `A` (priority) | 30 days (control jobs: 1 day) |
| `mail-flag` | `G` (normal) | 30 days |
| Deferred `mail-part` | `W` (bulk, custody) | 30 days |

Mail outlives connectivity outages measured in weeks; sneakernet mounts and `lxm://` paper jobs (SPEC §4.3) are valid bearers for every grade. Snapshots and flag operations are idempotent, so replays after crashes or bearer retries cost nothing; custody-flagged parts wait at the gateway until the client's CCS returns.

These grades are the profile default. An individual exchange MAY be escalated to `0` (flash) case-by-case — e.g. a GRIB weather request and its reply over a metered satellite bearer — by the submission front-end choosing the envelope grade at enqueue time, or by raising an already-queued job via the `grade <job_id> <new_grade>` control (SPEC §7.2). The profile itself never defaults mail traffic to `0`: flash is reserved for safety-critical traffic, and what qualifies on a given exchange is the operator's judgment, not the profile's.

## 9 Local Submission Interfaces (Informative)

The profile's wire contract is `mail-send`; any front-end that mints that envelope is conformant. Three shapes cover every host class, resolving the account identically: explicit flag or header, else the node's single configured default account.

| Front-end | Host class | Notes |
|-----------|------------|-------|
| SMTP submission listener (`rrcpd --mail-smtp 127.0.0.1:2525`) | Linux/boat/laptop hosts | Config-only for postfix (`relayhost`), msmtp, `git send-email`, any MUA. `250` at end-of-DATA means *RRCP custody accepted*, never sent; oversized submissions MUST be rejected `552`, never accepted-and-dropped. |
| sendmail pipe glue | hosts delegating via sendmail.cf mailers or postfix `pipe(8)` | One glue program (the MTA's `P=`/`argv=`) reads the message and enqueues; the MTA keeps aliases, rewriting, and its local queue. |
| Outbox directory pickup | ROM/embedded hosts (e.g. volvelle `mail/outbox/`) | Write an `.eml`, receive a `mail-send` job; no protocol at all. |

These front-ends are implementation tooling, not wire protocol: the registry's payload-format ownership (§ registration) covers the envelope they produce, not their flags or sockets.

## 10 Security & Resource Bounds

The mail-specific members of SPEC.md §8, normative for this profile:

- **Dacar scope per account:** a cap authorizes exactly one `rrcp:mail:<account>` relation set; the §5 dispatcher rejects anything beyond it before a handler runs (SPEC §5 step 3). A read-only client holding `ro` gets `mail-send`, `mail-flag`, and `mail-poll` rejected at the cap check.
- **`mailbox-readonly`:** accounts mounted read-only on the gateway (e.g. a shared archive) MUST reject state-changing operations with this reason even for otherwise-authorized senders.
- **Ingest bounds:** receivers refuse jobs exceeding the SPEC §8 ingest bound. Parts over `part_max_bytes` (recommended 4 MiB) are never queued for constrained clients (`part-too-large`); `send_max_bytes` (default 64 KiB) bounds `mail-send` payloads.
- **No credentials on the spool:** IMAP/SMTP/Winlink credentials are gateway-local configuration and MUST NOT appear in envelope args or payloads. The spool carries mail content only.
- **Structural-only interpretation:** gateways parse MIME structure for stubbing and splitting but never rewrite message bodies; clients MUST treat `application/rrcp-deferred` placeholders as untrusted render hints — display data comes from their headers, content only from a verified `mail-part` job.
- **Plaintext custody:** a gateway is a plaintext custody point by design; operators grant `rrcp:mail:<account>` objects only to nodes they trust with the account's contents.

### 1.6 Sneakernet bridges

[Sneakernet](https://sneakernet.eu/) — signed, store-and-forward messaging over couriered media (`sneakerd`, ed25519 sender authentication, XChaCha20 private messages) — integrates as a third gateway upstream type, alongside IMAP and Winlink. Two distinct modes MUST NOT be conflated:

1. **Sneakernet as a bearer for RRCP envelopes** is the spec's own sneakernet CLA (SPEC §4.3): mail jobs ride a couriered stick RRCP-to-RRCP like any other grade, with no bridge involved.
2. **Sneakernet as an upstream mail protocol** exchanges mail with Sneakermail peers (sneakernet's `org.sneakernet.mail` application) who never run RRCP. This is a gateway-local bridge, and no new commands are needed:

   - **Inbound (no bridge program):** Sneakermail's own `snprocmail` — the `org.sneakernet.mail` ingest command — already delivers the verified, decrypted payload (plain `message/rfc822`; no conversion needed) to a Maildir. The gateway points the account's `mail.ini` maildir at the RRCP account root and treats it like any other local delivery; from there the ordinary flow delivers it (`mail-list` push, `mail-get`), with the sneakernet message hash keying the synthesized `Message-ID` when the message lacks one (§1.3).
   - **Outbound (reuse the pipe glue):** `snsendmail` is sendmail-compatible — recipients as `name@<peer>.alt` arguments, the RFC 5322 message on stdin — exactly the §9 pipe-glue shape. The gateway resolves recipients (envelope or `To`/`Cc`) to Sneakermail addresses and invokes it; `.alt` recipients route mechanically (the peer key is embedded in the domain, confirmed by Sneakermail's own address codec), other domains need a gateway-local mapped route, and recipients without any resolvable route fail submission with the ordinary `send-failed` report (§5).
   - **Interop:** the Sneakermail payload *is* plain RFC 5322 (`Content-Type: message/rfc822`), so the bridge converts nothing — it only routes. Sneakermail ships the same front-end shapes as §9 (`snsendmail`, the localhost SMTP server `snsmtpd`, Maildir delivery), so a host bridging both networks runs the two stacks side by side, each minting its own network's envelope; the profile's contract on the spool (plain RFC 5322, §5; identity §1.3; semantics §2–§7) is unchanged.
   - **Trust:** sneakernet authenticates senders but provides no forward secrecy and is not anonymous (its own security model); the plaintext-custody boundary of §1.5 applies unchanged, and operators should treat a sneakernet peer grant like an SMTP relay grant — scoped to parties they trust with the account's contents.
   - **Client addresses:** a mail client behind a gateway needs no Sneakernet key of its own. The user's effective address is `<local-part>@<gateway peer key>.alt` — the Sneakermail multi-local-part model (one `sneakerd` node, one signing key, any number of local parts) — owned as an account attribute by the gateway, which publishes under its own key with the RFC 5322 `From:` carrying the human author. Transport authenticity is therefore the gateway's (the classic MSA/submission split), and a personal Sneakernet key requires running one's own `sneakerd` node.
   - **Identity binding:** RNS identity hashes never appear on sneakernet's wire — `sneakerd` requires its own ed25519 peer keys (`name@<peer>.alt`). The binding between a correspondent's Reticulum identity and their Sneakernet address is therefore local state: contact records (e.g. volvelle recfiles' `RnsIdentity` field with a `Route: sneakernet` entry) or a gateway-side map. Clients address such recipients in any form they know (RNS identity, contact name, `.alt` address); the gateway resolves through the binding, and the `.alt` form never leaks to clients. A deployment wanting a single key root MAY derive its Sneakernet keypair deterministically from the node's RNS identity, accepting that peers can only verify that binding out-of-band (the two public halves are not derivable from each other). When a correspondent runs RRCP, no binding is needed at all: the sneakernet CLA (SPEC §4.3) is already RNS-identity-addressed with Dacar-authorized envelopes — the bridge exists only for peers who never run RRCP.
