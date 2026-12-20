# Syncing over sneakernet with RRCP

Nothing beats the bandwidth of a UPS truck full of CD-ROMs — and RRCP doesn't try. The sneakernet convergence layer (SPEC.md §4.3) turns a USB stick or microSD card into a bearer: a courier walks envelopes between nodes that share no network at all. No daemons, no Reticulum interfaces, no radio. The stick is dumb media — plain files — and the intelligence lives at the endpoints, one `rrcp-sneakernet` command per visit.

Because RRCP is delay-tolerant by design (priority grades, custody retention, 42-day tombstones), multi-day latency is boring: the only quantity that matters is TTL, and the default one-week TTL covers any plausible trip.

## The math

A 128 GB microSD walked 5 km in an hour averages ~285 Mbit/s — six orders of magnitude over a LoRa interface, with seven orders worse latency. The grade table (§2.2) already treats bulk sync as `W`-grade traffic; a stick is the ultimate `W`-grade bearer, and `--max-grade` lets a trip carry everything down to `z`.

## How it fits together

The media layout is part of the interchange format, so a stick written by one RRCP implementation is ingestible by any other:

```text
<mount>/rrcp/
├── in/          # envelopes addressed to nodes down-route
├── tmp/         # staging for atomic rename() onto in/
└── delivered/   # zero-byte ingest ledger, named by envelope sha256
```

One command per courier visit, `rrcp-sneakernet <mount>` (share and authorization wiring match `rrcpd`), runs two phases:

**Unload — the stick feeds the node.** Every `in/` envelope addressed to this node is ingested into `rx/` after `sha256` and size-bound verification, marked in `delivered/` so the stick never re-offers it, and removed. Envelopes addressed to other nodes stay aboard (a courier visiting several islands is a multi-drop route). Expired envelopes are deleted (§3.1) and junk is consumed un-read. The §5 dispatcher then runs with `bearer=sneakernet` — a self-attested physical-media bearer, so the Dacar `cap` token is the entire security model: no link identity vouches for the sender on a stick, the capability does.

**Load — the node feeds the stick.** Eligible `tx/` jobs (grade within `--max-grade`, size within `--max-bytes`, not expiring before `--eta-minutes`, not already in the receiver's ledger) are copied onto `in/`. Custody-flagged jobs move to the spool's `custody/` until the CCS walks back on a later trip; unflagged jobs are consumed like on any other bearer.

With `--for <peer identity hash>` the command also acts as the daemon-equivalent of a scan interval: it scans every mounted share, queues changed content as a `G`-grade delta and a fresh `A`-grade manifest addressed to the peer, and drains them onto the stick. That makes a sneakernet endpoint fully standalone — no `rrcpd`, no Reticulum config, nothing but the mount command. Reply jobs the dispatcher generates (sync-pulls, reply manifests) are picked up by the load phase automatically, so a round trip carries the full sync verb loop (§6.2, `profiles/file-sync.md`) in both directions.

## Addressing a sneakernet peer

Envelope `dst` must name a hash the recipient owns. Over Reticulum links that is the peer's `rrcp.transport` destination; on a stick, use the peer's **identity hash** — it derives offline from the identity file (`rrcp-provision identity` prints it), so both islands can address each other before any courier departs. Reply jobs are addressed back to the triggering job's `src` automatically, so the return direction needs no configuration.

Keep one rule in mind: a job addressed to an identity hash will never drain over a transport link (the drain matches `rrcp.transport` destinations), so aim stick traffic at identity hashes and link traffic at transport destinations.

## Prerequisites

Python 3.9+ with the canonical package installed (this is the only implementation with the CLI so far; the JS library mirrors it — see the last section):

```sh
cd python
pip install -e .
```

Provisioning is identical to folder sync — each island needs a node identity, the share owner key (or provisioned grants), and the namespace salt. Walk through steps 1 of docs/file-sync.md once; none of it touches a network.

## A worked trip

Two islands, `harbor` (has internet, owns the vault) and `boat` (offline, keeps the logbook). One courier, one stick, no daemons anywhere.

```sh
# once, on any machine: identities (rrcp-provision prints both hashes)
rrcp-provision identity harbor.identity   # identity: 229f...
rrcp-provision identity boat.identity     # identity: 8f3a...
rrcp-provision owner owner.identity       # Dacar trust anchor
# salt: 64 hex chars, shared by every node of the share
```

**Departure day, at the harbor.** `--for` aims the trip at the boat's identity hash: the harbor scans its share, queues the changed content as a delta plus a fresh manifest, and drains both onto the stick:

```sh
rrcp-sneakernet /media/stick \
  --spool spool-harbor --share notes --share-root ~/notes \
  --node harbor --identity harbor.identity \
  --owner-key owner.identity --salt <salt-hex> \
  --for <boat identity hash>
# rrcp-sneakernet: ingested 0, carried 0, junk 0, expired 0, receipts 0
# rrcp-sneakernet: loaded 2, custody 0, ledger-skip 0, eta-skip 0, grade-skip 0, budget-skip 0
```

**Arrival, on the boat.** One mount ingests both jobs, verifies the caps, applies the note, and loads the boat's replies (a sync-pull for anything it still misses, plus its own manifest) back onto the stick:

```sh
rrcp-sneakernet /media/stick \
  --spool spool-boat --share notes --share-root ~/notes \
  --node boat --identity boat.identity \
  --owner-key owner.identity --salt <salt-hex>
# rrcp-sneakernet: ingested 2, ...
# rrcp-sneakernet: loaded 2, ...
```

**Return, at the harbor.** The stick carries the boat's pull; answering it queues a delta, which the load phase ships back:

```sh
rrcp-sneakernet /media/stick \
  --spool spool-harbor --share notes --share-root ~/notes \
  --node harbor --identity harbor.identity \
  --owner-key owner.identity --salt <salt-hex>
```

**Next trip, on the boat.** The delta arrives, the logbook note rides home, and both islands hold byte-identical shares:

```sh
rrcp-sneakernet /media/stick \
  --spool spool-boat --share notes --share-root ~/notes \
  --node boat --identity boat.identity \
  --owner-key owner.identity --salt <salt-hex>
# ~/notes/gear/anchor-watch.md now exists, harbor's logbook entry is on its way home
```

Four mount operations, zero packets. Every processed job leaves an audit line with the bearer recorded:

```text
# spool-boat/state/xferlog
1795829907 d91b31e92f362d09b860c23253a1e454 638 1 sneakernet A sync-manifest delivered
1795829907 d91b31e92f362d09b860c23253a1e454 659 0 sneakernet G sync-delta delivered
```

## Custody: when the stick must not lose the mail

Fire-and-forget is survivable for folder sync (the next manifest exchange re-discovers missing content), but for irreplaceable one-way cargo set the custody flag at enqueue time:

```sh
rrcp --spool spool-boat --identity boat.identity --owner-key owner.identity \
  --salt <salt-hex> --peer <harbor identity hash> \
  --cmd sync-delta --share notes --flag custody --grade W
```

The job moves to the spool's `custody/` when the stick departs and stays there until the receiver's Compressed Custody Signal (§4.2) returns on a later visit; the stick's `delivered/` ledger meanwhile prevents re-offering content the peer already took. The link transports (§4.1) already emit CCS and disposition-report records — the sneakernet bearer does not yet, so over stick-only routes a custody job is retained (and never re-sent by mistake thanks to the ledger) until acking lands there too.

Deltas applied while offline are exact: version vectors and `.sync-conflict-*` preservation (§6.1, `profiles/file-sync.md`) handle the concurrent edits that multi-day latency guarantees.

## Carrying grants on the stick

Dacar policy rides the same trip: grant and revocation deltas travel as sealed LXMF paper messages (`cmd=lxm`, SPEC §9) alongside the file-sync jobs — revocations at grade `0`, so they ride every trip, and grants at `G`. The seal carries the payload's entire confidentiality and authenticity story on a shared stick: the spool is inspectable at rest, the sealed packet is not. A node with no policy state yet fails closed; the initial trust anchors arrive as out-of-band provisioning (§9.4, `profiles/grant-sync.md`), never from the stick's unsealed traffic. Envelope TTLs for policy jobs are sized to the receivers' Dacar intake horizon — the same math as the `--eta-minutes` guard above, with a much longer horizon.

## Options worth knowing

- `--mode load` / `--mode unload` — run one phase only (e.g. load on departure, unload on arrival, when you know the direction).
- `--for <identity hash>` — aim the trip at a peer: scan shares, queue manifests and changed content toward it, then load. Omit it on a visit where you only want ingest and replies shipped.
- `--eta-minutes 120` — skip jobs that would expire mid-trip, so a slow journey never delivers dead letters.
- `--max-bytes 60000000000` — a media budget; the loader fills greedily in spool order (priority-then-FIFO) and skips what does not fit.
- `--max-grade G` — leave `W`-grade bulk for a bigger stick; every trip is a grade-policy decision like any other bearer.
- `--config rrcpd.conf` — the same multi-share config `rrcpd` uses, so a stick visit dispatches into every mounted share.

Running the mount command while `rrcpd` is also draining the spool is safe: worst case a job travels both bearers, and §5 replay protection consumes the duplicate. Persistent `rrcpd` nodes are what make visits cheap — wire the node into your service manager ([autostart.md](autostart.md)) so islands keep accumulating spool state between trips.

## JavaScript implementation

`javascript/src/sneakernet.js` mirrors the Python `Exchange` one-to-one on the injectable FS adapter contract, so a browser can serve as an endpoint (e.g. an OPFS-backed exchange directory). The two-spool courier round trip is exercised byte-for-byte against the same semantics in `javascript/test/sneakernet.test.js`.

## Troubleshooting

- **`ingested 0, carried 0` on the receiving island** — the stick's job is addressed to a hash this node does not own. `dst` must be the recipient's identity hash (what `rrcp-provision identity` prints), and `--identity` on the mount command must point at that same identity file.
- **`rejected:cap-denied` in xferlog** — the Dacar token did not authorize the sender on the share. Sneakernet has no link attestation, so the `cap` is checked alone; verify both islands share the same owner identity and salt.
- **`eta-skip` counts on every trip** — jobs' TTLs are shorter than your journey. Raise `--ttl` at enqueue time or accept that faster bearers should carry them.
- **The same job keeps riding the stick** — it was ingested by a peer, but not the one addressed in `dst`. Ledger entries are written only by the node that actually consumed the envelope.
- **Conflicts everywhere after a long trip** — expected: both islands edited for days. RRCP preserves the loser as `<name>.sync-conflict-<date>-<node>.<ext>`; merge and delete by hand.
