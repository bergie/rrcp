# Remote execution: fetching RSS on a connected host

RRCP's remote-execution story (the spec's `rrx` idea) lets an
internet-connected **gateway** node run allowlisted commands on behalf
of mesh nodes, with results flowing back as ordinary spool jobs. The
shipped command is `rss-fetch`: it fetches RSS/Atom feeds and delivers
the entries as Markdown notes into your synced share, so results land
in your Obsidian vault (or any folder-sync share) through the ordinary
sync-delta path and propagate to every node of the share.

It is the **reactive exception**, not the default. The Content Sync
profile ([`profiles/content-sync.md`](../profiles/content-sync.md)) is
the provisioned model: a gateway fetches subscribed feeds, weather,
and hazard sources **proactively on its own schedule** so the content
is ready in its store when any client drains the spool — clients never
wait on an internet fetch at sync time. `rss-fetch` remains the
on-demand fulfillment path for a user-initiated request (tapped link,
manual sync), and its per-URL seen-state makes scheduled repeats cheap.
For bulk article bodies, weather slots, and hazard alerts, use the
`content-*` profile verbs; `rss-fetch` suits the ask-and-deliver
note-into-share shape.

This guide reflects a live-verified setup: a local HTTP feed, a
gateway, and a sync node; the requested items appeared as notes within
seconds.

## The flow

1. Your node enqueues a small job: `cmd=rss-fetch`, grade A, with the
   feed URL as an argument. It fits in one Reticulum packet.
2. `rrcpd` drains it over its link to the gateway.
3. The gateway authorizes the job (a Dacar `execute` grant on the
   object `rrcp:cmd:rss-fetch`), fetches and parses the feed (RSS 2.0
   and Atom, standard library only), and renders each new entry as a
   Markdown note under `rss/<feed>/`.
4. The gateway replies with a `sync-delta` (grade G) addressed to your
   node's transport destination hash, carrying the notes.
5. Your node's ordinary `sync-delta` handler writes them into the
   share; the next scan versions them and folder sync propagates them
   to every other node of the share.

The gateway keeps per-URL seen-state (GUIDs, persisted under its spool
`state/` directory), so repeated fetches only deliver new entries. Note
paths embed a hash of the entry GUID, making them content-stable.

## Provisioning

The gateway needs the same provisioning as any sync node: the share
owner identity (`--owner-key`, an RNS identity file — see
docs/file-sync.md for the `rrcp-provision` flow), namespace salt
(`--salt`), its own RNS identity, and a node name used as the
version-vector origin on generated notes. It can also run with
provisioned grants instead: `--owner-public-key` plus
`--cap write=<token>` for its sync-delta replies.

## Running it

On the internet-connected host:

```sh
rrcp-gateway --spool spool-g --share notes --node gateway \
             --identity gateway.identity --owner-key owner.identity \
             --salt <salt-hex> --rns-config rns-g \
             --command rss-fetch
# rrcp-gateway: announcing 688deec70c62554ebb8193c29ee9581d
```

The gateway has no share root and sends no manifests — it answers
requests over whichever link exists, including links your nodes open to
it. Mounting the sync handlers over a null share, it also answers
peers' periodic manifests properly.

On your sync node (one that dials the gateway with `--peer`):

```sh
rrcpd --spool spool-a --share notes --share-root ~/vault \
      --node tdeck --identity node-a.identity \
      --owner-key owner.identity --salt <salt-hex> \
      --rns-config rns-a --interval 15 \
      --peer 688deec70c62554ebb8193c29ee9581d
```

## Requesting a fetch

From the sync node (or any node sharing its spool):

```sh
rrcp --spool spool-a --identity node-a.identity \
     --owner-key owner.identity --salt <salt-hex> \
     --peer 688deec70c62554ebb8193c29ee9581d \
     --cmd rss-fetch \
     --arg url=https://example.org/feed.xml \
     --arg share=notes --arg max_items=10
# queued A-6b0a4268-9a664f4f.rrcp
```

`--peer` is the gateway's announced destination hash; `--share` names
the share the generated notes should land in. Seconds later:

```text
~/vault/rss/<feed-host>/20261128-anchor-watch-notes-f10bf0ea.md
```

with content like:

```markdown
# Anchor watch notes

- Link: https://example.org/log/1
- Published: 2026-11-28
- Feed: http://127.0.0.1:42490/feed.xml

Held ground in force 6 overnight.
```

The xferlogs tell the story: the gateway logs `rss-fetch delivered`,
your node logs the reply as `sync-delta delivered`.

## Scheduling fetches

`rrcp` enqueues once. For periodic fetches, run it from cron/systemd
timers with the same arguments — the gateway's seen-state keeps repeats
cheap (a fetch with nothing new sends no reply at all).

## Writing your own commands

A command is an allowlisted handler: a callable `(envelope, args,
context)` registered in the dispatcher. `context` carries the
authenticated sender (`sender_hash`, the link-attested RNS Identity
hash) and `sender_destination_hash` for addressing replies; reply jobs
should use the same enqueueing helpers the built-in handlers use so
caps and destinations stay right. Authorization is automatic: requesters
need an `execute` grant on `rrcp:cmd:<name>`, which `rrcp` mints for
its own jobs. Arbitrary shell execution is deliberately impossible —
only registered handlers run. The RSS implementation
(`python/rrcp/commands/rss.py`) is the reference for the shape: fetch,
render, reply-as-sync-delta.

## Notes and limits

- Feed parsing is RSS 2.0 + Atom via `xml.etree`; descriptions are
  crudely tag-stripped to plain text.
- The gateway must hold the share owner key (or a provisioned
  `write` grant via `--owner-public-key` + `--cap`): it mints the
  `sync-delta` write cap for its replies.
- HTTP fetches use a 20-second timeout and a descriptive User-Agent;
  there is no proxy support yet.
