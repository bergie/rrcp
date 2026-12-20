# Remote execution: fetching RSS on a connected host

The remote-execution story of RRCP (the spec's `rrx` idea) lets an internet-connected **gateway** node run allowlisted commands on behalf of mesh nodes. Results flow back as ordinary spool jobs. The shipped command is `rss-fetch`. It fetches RSS and Atom feeds and delivers the entries as Markdown notes into your synced share. Results land in your Obsidian vault (or any folder-sync share) through the ordinary sync-delta path. They propagate to every node of the share.

It is the **reactive exception**, not the default. The Content Sync profile ([`profiles/content-sync.md`](../profiles/content-sync.md)) is the provisioned model. A gateway fetches subscribed feeds, weather, and hazard sources **proactively on its own schedule**. The content is ready in its store when any client drains the spool. Clients never wait on an internet fetch at sync time. `rss-fetch` remains the on-demand fulfillment path for a user-initiated request (tapped link, manual sync). Its per-URL seen-state makes scheduled repeats cheap. For bulk article bodies, weather slots, and hazard alerts, use the `content-*` profile verbs. `rss-fetch` suits the ask-and-deliver note-into-share shape.

This guide reflects a live-verified setup (a local HTTP feed, a gateway, and a sync node). The requested items appeared as notes within seconds.

## The flow

1. Your node enqueues a small job with `cmd=rss-fetch` and grade A. The feed URL rides as an argument. The job fits in one Reticulum packet.
2. `rrcpd` drains it over its link to the gateway.
3. The gateway authorizes the job (a Dacar `execute` grant on the object `rrcp:cmd:rss-fetch`). It fetches and parses the feed (RSS 2.0 and Atom, standard library only). It renders each new entry as a Markdown note under `rss/<feed>/`.
4. The gateway replies with a `sync-delta` (grade G) addressed to the transport destination hash of your node. The reply carries the notes.
5. The ordinary `sync-delta` handler of your node writes them into the share. The next scan versions them and folder sync propagates them to every other node of the share.

The gateway keeps per-URL seen-state (GUIDs, persisted under the `state/` directory of its spool). Repeated fetches then deliver only new entries. Note paths embed a hash of the entry GUID. The paths stay content-stable.

## Provisioning

The gateway needs the same provisioning as any sync node. It needs the share owner identity (`--owner-key`, an RNS identity file). docs/file-sync.md describes the `rrcp-provision` flow. It needs the namespace salt (`--salt`), its own RNS identity, and a node name. The node name is the version-vector origin on generated notes. The gateway can also run with provisioned grants instead (`--owner-public-key` plus `--cap write=<token>`) for its sync-delta replies.

## Running it

On the internet-connected host:

```sh
rrcp-gateway --spool spool-g --share notes --node gateway \
             --identity gateway.identity --owner-key owner.identity \
             --salt <salt-hex> --rns-config rns-g \
             --command rss-fetch
# rrcp-gateway: announcing 688deec70c62554ebb8193c29ee9581d
```

The gateway has no share root and sends no manifests. It answers requests over whichever link exists, including links that your nodes open to it. It mounts the sync handlers over a null share. It also answers the periodic manifests of peers properly.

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

`--peer` is the announced destination hash of the gateway. `--share` names the share that receives the generated notes. Seconds later:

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

The xferlogs tell the story. The gateway logs `rss-fetch delivered`. Your node logs the reply as `sync-delta delivered`.

## Scheduling fetches

`rrcp` enqueues once. For periodic fetches, run it from cron or systemd timers with the same arguments. The seen-state of the gateway keeps repeats cheap. A fetch with nothing new sends no reply at all.

## Writing your own commands

A command is an allowlisted handler. It is a callable `(envelope, args, context)` registered in the dispatcher. `context` carries the authenticated sender (`sender_hash`, the link-attested RNS Identity hash) and `sender_destination_hash` for addressing replies. Reply jobs must use the same enqueueing helpers that the built-in handlers use. Caps and destinations then stay right. Authorization is automatic. Requesters need an `execute` grant on `rrcp:cmd:<name>`. `rrcp` mints that grant for its own jobs. Arbitrary shell execution is deliberately impossible. Only registered handlers run. The RSS implementation (`python/rrcp/commands/rss.py`) is the reference for the shape: fetch, render, reply as sync-delta.

## Notes and limits

- Feed parsing covers RSS 2.0 and Atom via `xml.etree`. The parser strips tags from descriptions. The result is plain text.
- The gateway must hold the share owner key (or a provisioned `write` grant via `--owner-public-key` and `--cap`). It mints the `sync-delta` write cap for its replies.
- HTTP fetches use a 20-second timeout and a descriptive User-Agent. Proxy support does not exist yet.
