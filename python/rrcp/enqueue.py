"""``rrcp`` — enqueue a job into the local spool (SPEC.md §2 companion tooling).

Requests a remote-execution command on a peer (e.g. an RSS gateway) or
triggers folder-sync work; the local ``rrcpd`` drains the spool over its
links. The envelope carries a Dacar cap minted for this node: sync verbs
need the share relation, other commands an ``execute`` grant on
``rrcp:cmd:<cmd>``.
"""

import argparse
import sys
import time
import uuid

from . import Envelope
from .auth import ShareAuthority, authorization_target
from .spool import Spool


def build_parser():
    parser = argparse.ArgumentParser(
        prog="rrcp",
        description="Enqueue an RRCP job into the local spool",
    )
    parser.add_argument("--spool", required=True, help="spool directory root")
    parser.add_argument("--identity", required=True, help="RNS Identity file")
    parser.add_argument("--owner-key", required=True, help="share owner Ed25519 private key (PEM)")
    parser.add_argument("--salt", required=True, help="namespace salt (hex)")
    parser.add_argument("--peer", required=True, help="destination transport hash (hex)")
    parser.add_argument("--cmd", required=True, help="command to enqueue (e.g. rss-fetch)")
    parser.add_argument(
        "--arg", action="append", default=[], metavar="KEY=VALUE", help="command argument"
    )
    parser.add_argument("--share", help="share name, required for sync-* commands")
    parser.add_argument("--grade", default="A", help="priority grade (default A)")
    parser.add_argument("--ttl", type=int, default=604800, help="job lifetime seconds")
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    from .cli import load_owner

    import RNS

    if len(args.grade) != 1:
        parser.error("--grade must be a single priority-grade character")
    try:
        bytes.fromhex(args.salt)
        peer_hash = bytes.fromhex(args.peer)
    except ValueError:
        parser.error("--salt and --peer must be hex")
    if len(peer_hash) != 16:
        parser.error("--peer must be a 32-hex-char transport destination hash")

    job_args = {}
    for token in args.arg:
        key, sep, value = token.partition("=")
        if not sep or not key or key in job_args:
            parser.error(f"malformed --arg: {token}")
        job_args[key] = value
    if args.share:
        job_args.setdefault("share", args.share)

    identity = RNS.Identity.from_file(args.identity)
    owner_key, owner_hash = load_owner(args.owner_key)
    authority = ShareAuthority(
        job_args.get("share", "default"), owner_key, owner_hash, salt=bytes.fromhex(args.salt)
    )

    try:
        target = authorization_target(args.cmd, job_args)
    except ValueError as exc:
        parser.error(str(exc))
    if target is None:
        parser.error(f"{args.cmd} is an internal record, not a user command")
    object_id, relation = target
    cap = authority.mint_grant(object_id, relation, identity.hash)

    spool = Spool(args.spool)
    envelope = Envelope(
        {
            "v": "1",
            "id": uuid.uuid4().hex[:8],
            "grade": args.grade,
            "src": identity.hash.hex(),
            "dst": peer_hash.hex(),
            "created": str(int(time.time())),
            "ttl": str(args.ttl),
            "cmd": args.cmd,
            "args": " ".join(f"{key}={value}" for key, value in sorted(job_args.items())),
            "cap": cap,
        }
    )
    spool.enqueue(envelope)
    print(f"queued {envelope.filename}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
