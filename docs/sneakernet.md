# Syncing over sneakernet with RRCP

Nothing beats the bandwidth of a UPS truck full of CD-ROMs. RRCP does not try. The sneakernet convergence layer (SPEC.md §4.3) turns a USB stick or microSD card into a bearer. A courier walks envelopes between nodes that share no network at all. No daemons, no Reticulum interfaces, no radio. The stick is dumb media (plain files). The intelligence lives at the endpoints. One `rrcp-sneakernet` command runs per visit.

RRCP is delay-tolerant by design (priority grades, custody retention, 42-day tombstones). Multi-day latency is boring. The only quantity that matters is TTL. The default one-week TTL covers any plausible trip.

## The math

A 128 GB microSD that walks 5 km in an hour averages ~285 Mbit/s. That is six orders of magnitude over a LoRa interface, with seven orders worse latency. The grade table (§2.2) already treats bulk sync as `W`-grade traffic. A stick is the ultimate `W`-grade bearer. `--max-grade` lets a trip carry everything down to `z`.

## How it fits together

The media layout is part of the interchange format. A stick written by one RRCP implementation is ingestible by any other:

```text
<mount>/rrcp/
├── in/          # envelopes addressed to nodes down-route
├── tmp/         # staging for atomic rename() onto in/
└── delivered/   # zero-byte ingest ledger, named by envelope sha256
```

One command per courier visit, `rrcp-sneakernet <mount>` (share and authorization wiring match `rrcpd`), runs two phases:

**Unload: the stick feeds the node.** The command ingests every `in/` envelope addressed to this node into `rx/`. It verifies the `sha256` and the size bound first. It marks the envelope in `delivered/`, so the stick never re-offers it. Then it removes the envelope. Envelopes addressed to other nodes stay aboard. A courier that visits several islands runs a multi-drop route. The command deletes expired envelopes (§3.1) and consumes junk un-read. The §5 dispatcher then runs with `bearer=sneakernet`. That bearer is self-attested physical media. The Dacar `cap` token is the entire security model. No link identity vouches for the sender on a stick. The capability does.

**Load: the node feeds the stick.** The command copies eligible `tx/` jobs onto `in/`. Eligible jobs fit the grade within `--max-grade` and the size within `--max-bytes`. They do not expire before `--eta-minutes`. They are not already in the ledger of the receiver. Custody-flagged jobs move to the `custody/` directory of the spool. The CCS walks back on a later trip. The command consumes unflagged jobs like on any other bearer.

With `--for <peer identity hash>` the command also acts as the daemon-equivalent of a scan interval. It scans every mounted share. It queues changed content as a `G`-grade delta and a fresh `A`-grade manifest addressed to the peer. It drains them onto the stick. That makes a sneakernet endpoint fully standalone. It needs no `rrcpd`, no Reticulum config, nothing but the mount command. The load phase picks up the reply jobs that the dispatcher generates (sync-pulls, reply manifests) automatically. A round trip then carries the full sync verb loop (§6.2, `profiles/file-sync.md`) in both directions.

## Addressing a sneakernet peer

Envelope `dst` must name a hash that the recipient owns. Over Reticulum links that is the `rrcp.transport` destination of the peer. On a stick, use the **identity hash** of the peer. The hash derives offline from the identity file (`rrcp-provision identity` prints it). Both islands can address each other before any courier departs. Reply jobs go back to the `src` of the triggering job automatically. The return direction needs no configuration.

Keep one rule in mind. A job addressed to an identity hash never drains over a transport link. The drain matches `rrcp.transport` destinations. Aim stick traffic at identity hashes and link traffic at transport destinations.

## Prerequisites

Python 3.9+ with the canonical package installed. This is the only implementation with the CLI so far. The JS library mirrors it (see the last section):

```sh
cd python
pip install -e .
```

Provisioning is identical to folder sync. Each island needs a node identity, the share owner key (or provisioned grants), and the namespace salt. Walk through steps 1 of docs/file-sync.md once. None of it touches a network.

## A worked trip

Two islands, `harbor` (has internet, owns the vault) and `boat` (offline, keeps the logbook). One courier, one stick, no daemons anywhere.

```sh
# once, on any machine: identities (rrcp-provision prints both hashes)
rrcp-provision identity harbor.identity   # identity: 229f...
rrcp-provision identity boat.identity     # identity: 8f3a...
rrcp-provision owner owner.identity       # Dacar trust anchor
# salt: 64 hex chars, shared by every node of the share
```

**Departure day, at the harbor.** `--for` aims the trip at the identity hash of the boat. The harbor scans its share, queues the changed content as a delta plus a fresh manifest, and drains both onto the stick:

```sh
rrcp-sneakernet /media/stick \
  --spool spool-harbor --share notes --share-root ~/notes \
  --node harbor --identity harbor.identity \
  --owner-key owner.identity --salt <salt-hex> \
  --for <boat identity hash>
# rrcp-sneakernet: ingested 0, carried 0, junk 0, expired 0, receipts 0
# rrcp-sneakernet: loaded 2, custody 0, ledger-skip 0, eta-skip 0, grade-skip 0, budget-skip 0
```

**Arrival, on the boat.** One mount ingests both jobs, verifies the caps, applies the note, and loads the replies of the boat (a sync-pull for anything it still misses, plus its own manifest) back onto the stick:

```sh
rrcp-sneakernet /media/stick \
  --spool spool-boat --share notes --share-root ~/notes \
  --node boat --identity boat.identity \
  --owner-key owner.identity --salt <salt-hex>
# rrcp-sneakernet: ingested 2, ...
# rrcp-sneakernet: loaded 2, ...
```

**Return, at the harbor.** The stick carries the pull of the boat. Answering it queues a delta. The load phase ships the delta back:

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

Fire-and-forget is survivable for folder sync. The next manifest exchange re-discovers missing content. For irreplaceable one-way cargo, set the custody flag at enqueue time:

```sh
rrcp --spool spool-boat --identity boat.identity --owner-key owner.identity \
  --salt <salt-hex> --peer <harbor identity hash> \
  --cmd sync-delta --share notes --flag custody --grade W
```

The job moves to the `custody/` directory of the spool when the stick departs. It stays there until the Compressed Custody Signal of the receiver (§4.2) returns on a later visit. The `delivered/` ledger of the stick prevents re-offering content that the peer already took. The link transports (§4.1) already emit CCS and disposition-report records. The sneakernet bearer does not emit them yet. Over stick-only routes, the system retains a custody job (and never re-sends it by mistake thanks to the ledger) until acking lands there too.

Deltas applied while offline are exact. Version vectors and `.sync-conflict-*` preservation (§6.1, `profiles/file-sync.md`) handle the concurrent edits that multi-day latency guarantees.

## Carrying grants on the stick

Dacar policy rides the same trip. Grant and revocation deltas travel as sealed LXMF paper messages (`cmd=lxm`, SPEC §9) alongside the file-sync jobs. Revocations ride at grade `0` and so ride every trip. Grants ride at `G`. The seal carries the whole confidentiality and authenticity story of the payload on a shared stick. The spool is inspectable at rest. The sealed packet is not. A node with no policy state yet fails closed. The initial trust anchors arrive as out-of-band provisioning (§9.4, `profiles/grant-sync.md`), never from the unsealed traffic of the stick. The envelope TTLs for policy jobs match the Dacar intake horizon of the receivers. That is the same math as the `--eta-minutes` guard above, with a much longer horizon.

## Options worth knowing

- `--mode load` and `--mode unload` run one phase only (for example load on departure and unload on arrival, when you know the direction).
- `--for <identity hash>` aims the trip at a peer. It scans shares, queues manifests and changed content toward the peer, then loads. Omit it on a visit where you only want ingest and replies shipped.
- `--eta-minutes 120` skips jobs that would expire mid-trip. A slow journey then never delivers dead letters.
- `--max-bytes 60000000000` sets a media budget. The loader fills greedily in spool order (priority-then-FIFO) and skips what does not fit.
- `--max-grade G` leaves `W`-grade bulk for a bigger stick. Every trip is a grade-policy decision like any other bearer.
- `--config rrcpd.conf` takes the same multi-share config that `rrcpd` uses. A stick visit then dispatches into every mounted share.

You can run the mount command while `rrcpd` also drains the spool. Worst case a job travels both bearers. §5 replay protection consumes the duplicate. Persistent `rrcpd` nodes make visits cheap. Wire the node into your service manager ([autostart.md](autostart.md)). Islands then keep accumulating spool state between trips.

## JavaScript implementation

`javascript/src/sneakernet.js` mirrors the Python `Exchange` one-to-one on the injectable FS adapter contract. A browser can serve as an endpoint (for example an OPFS-backed exchange directory). `javascript/test/sneakernet.test.js` exercises the two-spool courier round trip byte-for-byte against the same semantics.

## Troubleshooting

- **`ingested 0, carried 0` on the receiving island**. The stick job is addressed to a hash that this node does not own. `dst` must be the identity hash of the recipient (what `rrcp-provision identity` prints). `--identity` on the mount command must point at that same identity file.
- **`rejected:cap-denied` in xferlog**. The Dacar token did not authorize the sender on the share. Sneakernet has no link attestation, so the system checks the `cap` alone. Verify that both islands share the same owner identity and salt.
- **`eta-skip` counts on every trip**. The TTLs of the jobs are shorter than your journey. Raise `--ttl` at enqueue time, or accept that faster bearers can carry them.
- **The same job keeps riding the stick**. A peer ingested it, but not the peer addressed in `dst`. Only the node that consumed the envelope writes the ledger entry.
- **Conflicts everywhere after a long trip**. That is expected. Both islands edited for days. RRCP preserves the loser as `<name>.sync-conflict-<date>-<node>.<ext>`. Merge and delete by hand.
