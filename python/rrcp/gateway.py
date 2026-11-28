"""``rrcp-gateway`` — an internet-connected remote-execution node.

Runs the transport, dispatcher, and a set of allowlisted remote-execution
commands (e.g. ``rss-fetch``), without participating in folder sync: it
has no share root and sends no manifests. Nodes address jobs to its
announced transport destination hash; replies are addressed back to each
job's sender and ride whichever link exists — including the link the
requesting node opened. Provisioning (owner key + salt) matches ``rrcpd``.
"""

import argparse
import os
import sys
import time

from .auth import ShareAuthority
from .cli import load_owner
from .commands.rss import make_rss_fetch_handler
from .dispatcher import Dispatcher
from .spool import Spool


def build_parser():
    parser = argparse.ArgumentParser(
        prog="rrcp-gateway",
        description="RRCP remote-execution gateway (no folder sync)",
    )
    parser.add_argument("--spool", required=True, help="spool directory root")
    parser.add_argument("--share", default="notes", help="share name for replies and null-sync participation")
    parser.add_argument("--node", required=True, help="this node's name (version-vector origin)")
    parser.add_argument("--identity", required=True, help="RNS Identity file")
    parser.add_argument("--owner-key", required=True, help="share owner Ed25519 private key (PEM)")
    parser.add_argument("--salt", required=True, help="namespace salt (hex)")
    parser.add_argument("--peer", help="optional destination hash to dial proactively")
    parser.add_argument("--rns-config", help="RNS config directory (default: standard location)")
    parser.add_argument(
        "--command",
        action="append",
        default=[],
        choices=("rss-fetch",),
        help="remote-execution command to expose (repeatable)",
    )
    return parser


def build_gateway(args):
    import RNS

    from .sync.engine import SyncEngine
    from .sync.index import SyncIndex
    from .cli import build_handlers
    from .transport import Transport

    spool = Spool(args.spool)
    identity = RNS.Identity.from_file(args.identity)
    owner_key, owner_hash = load_owner(args.owner_key)
    salt = bytes.fromhex(args.salt)
    authority = ShareAuthority(args.share, owner_key, owner_hash, salt=salt)
    # the gateway mounts the sync handlers over a null share (an empty
    # scratch root): syncing peers' manifests get proper reply-manifests,
    # and the gateway can even participate as an empty node
    scratch_root = os.path.join(spool.root, "gateway-share")
    os.makedirs(scratch_root, exist_ok=True)
    index = SyncIndex(share=args.share, root=scratch_root, node=args.node)
    engine = SyncEngine(index, scratch_root)
    handlers = dict(
        build_handlers(engine, spool, authority, identity.hash)
    )
    if "rss-fetch" in args.command:
        handlers["rss-fetch"] = make_rss_fetch_handler(
            spool,
            authority,
            identity.hash,
            node_name=args.node,
            state_dir=os.path.join(spool.root, "state"),
        )
    dispatcher = Dispatcher(
        spool,
        policy=_gateway_policy(owner_hash, salt, owner_key),
        handlers=handlers,
    )
    transport = Transport(identity, spool, dispatcher)
    peer_hash = bytes.fromhex(args.peer) if args.peer else None
    return spool, dispatcher, transport, identity, peer_hash


def _gateway_policy(owner_hash, salt, owner_key):
    from .auth import SharePolicy

    return SharePolicy(owner_hash, salt=salt, owner_public_key=owner_key.public_key().public_bytes_raw())


def run_gateway(args):
    import RNS

    if args.rns_config:
        RNS.Reticulum(args.rns_config)
    else:
        RNS.Reticulum()

    spool, dispatcher, transport, identity, peer_hash = build_gateway(args)
    transport.announce()
    print(f"rrcp-gateway: announcing {transport.destination_hash.hex()}", file=sys.stderr)
    if not args.command:
        print("rrcp-gateway: no --command given; acting as a relay only", file=sys.stderr)

    next_announce = 0.0
    next_connect = 0.0
    next_seen_prune = 0.0
    try:
        while True:
            now = time.monotonic()
            if now >= next_announce:
                transport.announce()
                next_announce = now + 5
            if now >= next_seen_prune:
                spool.prune_seen(int(time.time()))
                next_seen_prune = now + 3600
            if peer_hash and not transport.links and now >= next_connect:
                try:
                    transport.connect(peer_hash)
                except ConnectionError as exc:
                    print(f"rrcp-gateway: {exc}", file=sys.stderr)
                next_connect = now + 5
            for link in list(transport.links):
                transport.drain(link)
            time.sleep(0.2)
    except KeyboardInterrupt:
        print("rrcp-gateway: shutting down", file=sys.stderr)


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        bytes.fromhex(args.salt)
    except ValueError:
        parser.error("--salt must be hex")
    if args.peer:
        if len(args.peer) != 32:
            parser.error("--peer must be a 32-hex-char transport destination hash")
        try:
            bytes.fromhex(args.peer)
        except ValueError:
            parser.error("--peer must be hex")
    run_gateway(args)


if __name__ == "__main__":
    main()
