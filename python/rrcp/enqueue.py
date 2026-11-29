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

from . import Envelope, KNOWN_FLAGS
from .auth import (
    ProvisionedCaps,
    ShareAuthority,
    authorization_target,
    load_owner,
    owner_hash_from_public_key,
    parse_caps,
)
from .spool import Spool


def build_parser():
    parser = argparse.ArgumentParser(
        prog="rrcp",
        description="Enqueue an RRCP job into the local spool",
    )
    parser.add_argument("--spool", required=True, help="spool directory root")
    parser.add_argument("--identity", required=True, help="RNS Identity file")
    owner = parser.add_mutually_exclusive_group(required=True)
    owner.add_argument(
        "--owner-key",
        help="share owner RNS identity file (this node mints its own grants)",
    )
    owner.add_argument(
        "--owner-public-key",
        help="share owner's 64-byte RNS public key as hex (with --cap tokens)",
    )
    parser.add_argument(
        "--cap",
        action="append",
        default=[],
        metavar="RELATION=TOKEN",
        help="provisioned grant token (repeat: read=, write=, execute=,"
        " or share-labeled like notes/write=)",
    )
    parser.add_argument("--salt", required=True, help="namespace salt (hex)")
    parser.add_argument("--peer", required=True, help="destination transport hash (hex)")
    parser.add_argument("--cmd", required=True, help="command to enqueue (e.g. rss-fetch)")
    parser.add_argument(
        "--arg", action="append", default=[], metavar="KEY=VALUE", help="command argument"
    )
    parser.add_argument("--share", help="share name, required for sync-* commands")
    parser.add_argument("--grade", default="A", help="priority grade (default A)")
    parser.add_argument(
        "--flag",
        action="append",
        default=[],
        metavar="FLAG",
        help="DTN flag to set (repeat: custody, report-deliv, report-del);"
        " custody makes the stick/peer trip retain the job until a CCS ack",
    )
    parser.add_argument("--ttl", type=int, default=604800, help="job lifetime seconds")
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    import RNS

    if len(args.grade) != 1:
        parser.error("--grade must be a single priority-grade character")
    try:
        salt = bytes.fromhex(args.salt)
        peer_hash = bytes.fromhex(args.peer)
    except ValueError:
        parser.error("--salt and --peer must be hex")
    if len(salt) != 32:
        parser.error("--salt must be 64 hex chars (32 bytes)")
    if len(peer_hash) != 16:
        parser.error("--peer must be a 32-hex-char transport destination hash")
    unknown_flags = [flag for flag in args.flag if flag not in KNOWN_FLAGS]
    if unknown_flags:
        parser.error(f"unknown --flag: {', '.join(unknown_flags)}")
    if args.owner_public_key:
        try:
            owner_public_key = bytes.fromhex(args.owner_public_key)
        except ValueError:
            parser.error("--owner-public-key must be hex")
        if len(owner_public_key) != 64:
            parser.error("--owner-public-key must be a 64-byte RNS public key (128 hex chars)")
    try:
        parse_caps(args.cap)
    except ValueError as exc:
        parser.error(str(exc))

    job_args = {}
    for token in args.arg:
        key, sep, value = token.partition("=")
        if not sep or not key or key in job_args:
            parser.error(f"malformed --arg: {token}")
        job_args[key] = value
    if args.share:
        job_args.setdefault("share", args.share)

    identity = RNS.Identity.from_file(args.identity)
    salt = bytes.fromhex(args.salt)
    share = job_args.get("share")
    if args.owner_key:
        owner_identity, owner_hash = load_owner(args.owner_key)
        authority = ShareAuthority(share or "default", owner_identity, salt=salt)
    else:
        owner_public_key = bytes.fromhex(args.owner_public_key)
        # full 64-byte RNS public key; the keyring pins its Ed25519 half
        owner_hash = owner_hash_from_public_key(owner_public_key)
        signing_key = owner_public_key[32:]
        # a single job: unlabeled provisions suffice for execute caps;
        # share-labeled ones apply when the job names a share (labeled wins)
        unlabeled, labeled = parse_caps(args.cap)
        caps = dict(labeled.get(share, {})) if share else {}
        for relation, token in unlabeled.items():
            caps.setdefault(relation, token)
        authority = ProvisionedCaps(
            owner_hash,
            salt,
            signing_key,
            identity.hash,
            share=share,
            caps=caps,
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
    fields = {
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
    if args.flag:
        fields["flags"] = ",".join(args.flag)
    envelope = Envelope(fields)
    spool.enqueue(envelope)
    print(f"queued {envelope.filename}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
