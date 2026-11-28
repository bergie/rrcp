"""rrcpd — spool scheduler, transport daemon, and execution dispatcher.

Companion tooling per SPEC.md §2: the daemon wires one share's
:class:`~rrcp.sync.engine.SyncEngine` to a spool, the RNS transport CLA,
and the Dacar-enforcing dispatcher, then keeps the share converging with
a configured one-hop peer. Reply jobs (sync-pull, outbound sync-delta)
are enqueued into the local spool and ride whichever link exists —
including the inbound link the peer opened — so a single link carries
the full bidirectional §6.2 verb flow.
"""

import argparse
import os
import sys
import time
import uuid

from . import Envelope
from .auth import (
    ProvisionedCaps,
    RELATION_READ,
    RELATION_WRITE,
    ShareAuthority,
    SharePolicy,
    load_owner,
    owner_hash_from_public_key,
    parse_caps,
)
from .dispatcher import Dispatcher
from .spool import Spool
from .sync.engine import SyncEngine
from .sync.index import SyncIndex

DEFAULT_TTL = 604800  #: one week (§3.1)


def build_handlers(engine, spool, authority, identity_hash, ttl=DEFAULT_TTL, now=None):
    """Return the allowlisted §6.2 handlers wired to reply-job enqueueing.

    Reply jobs (sync-pull, sync-delta answers) are addressed to the
    *sender's transport destination hash* when the convergence layer
    provides one (``context['sender_destination_hash']``), falling back
    to the sender's identity hash for out-of-band ingest, so they work
    over any inbound link regardless of whether this node has a
    ``--peer`` configured for proactive pushes. Jobs carry caps minted
    for *identity_hash* (this node's grants on the shared namespace).
    """

    def _time():
        if now is None:
            return int(time.time())
        if callable(now):
            return int(now())
        return int(now)

    def enqueue(cmd, grade, payload, relation, dst_hash):
        created = _time()
        envelope = Envelope(
            {
                "v": "1",
                "id": uuid.uuid4().hex[:8],
                "grade": grade,
                "src": identity_hash.hex(),
                "dst": dst_hash.hex(),
                "created": str(created),
                "ttl": str(ttl),
                "cmd": cmd,
                "args": f"share={engine.index.share}",
                "cap": authority.mint(relation, identity_hash),
            },
            payload,
        )
        spool.enqueue(envelope)

    def sender_destination(envelope, context):
        """Routable destination for a reply to *envelope*, when known."""
        if context and context.get("sender_destination_hash"):
            return context["sender_destination_hash"]
        return bytes.fromhex(envelope.fields["src"])

    def require_own_share(args):
        """Reject jobs whose ``share`` arg names a share this node does not mount.

        The dispatcher authorizes against the object the *envelope* claims
        (``rrcp:sync:<share>``), so a peer with a legitimate write grant on
        one share could otherwise push into a different share this node
        happens to mount. Handlers are bound to one share each, so a
        mismatched job must never run against local state.
        """
        claimed = args.get("share")
        if claimed != engine.index.share:
            raise ValueError(
                f"share mismatch: this node mounts {engine.index.share!r},"
                f" not {claimed!r}"
            )

    def sync_manifest(envelope, args, context=None):
        require_own_share(args)
        decision = engine.receive_manifest(envelope.payload)
        reply_to = sender_destination(envelope, context)
        if decision.pull:
            pull_payload = ("\n".join(decision.pull) + "\n").encode()
            enqueue("sync-pull", "A", pull_payload, RELATION_READ, reply_to)
        if decision.delta:
            enqueue("sync-delta", "G", decision.delta, RELATION_WRITE, reply_to)
        if not args.get("no_ack"):
            # answer with our own manifest so the sender discovers local-
            # only edits; flagged no_ack=1 so the exchange terminates
            reply = manifest_envelope(
                engine, authority, identity_hash, reply_to, now=_time()
            )
            reply.fields["args"] += " no_ack=1"
            spool.enqueue(reply)

    def sync_pull(envelope, args, context=None):
        require_own_share(args)
        paths = [path for path in envelope.payload.decode("utf-8").split("\n") if path]
        delta = engine.build_pull_delta(paths)
        if delta:
            enqueue(
                "sync-delta",
                "G",
                delta,
                RELATION_WRITE,
                sender_destination(envelope, context),
            )

    def sync_delta(envelope, args, context=None):
        require_own_share(args)
        engine.apply_delta(envelope.payload)

    return {
        "sync-manifest": sync_manifest,
        "sync-pull": sync_pull,
        "sync-delta": sync_delta,
    }


def build_owner_material(args, identity_hash, share):
    """Resolve owner credentials from either ``--owner-key`` (an RNS
    identity file, minting its own grants) or ``--owner-public-key`` plus
    provisioned ``--cap`` tokens (a peer that holds only grants).

    Returns ``(authority, owner_hash, owner_public_key)``; *authority*
    satisfies the :class:`~rrcp.auth.ShareAuthority` minting interface in
    both modes.
    """
    salt = bytes.fromhex(args.salt)
    if args.owner_key:
        owner_identity, owner_hash = load_owner(args.owner_key)
        authority = ShareAuthority(share, owner_identity, salt=salt)
        return authority, owner_hash, owner_identity.sig_pub_bytes
    owner_public_key = bytes.fromhex(args.owner_public_key)
    owner_hash = owner_hash_from_public_key(owner_public_key)
    authority = ProvisionedCaps(
        owner_hash,
        salt,
        owner_public_key,
        identity_hash,
        share=share,
        caps=parse_caps(getattr(args, "cap", None)),
    )
    return authority, owner_hash, owner_public_key


def build_node(args):
    """Wire spool, engine, dispatcher, and transport from CLI arguments."""
    import RNS

    from .transport import Transport

    os.makedirs(args.share_root, exist_ok=True)
    spool = Spool(args.spool)
    identity = RNS.Identity.from_file(args.identity)
    authority, owner_hash, owner_public_key = build_owner_material(
        args, identity.hash, args.share
    )
    salt = bytes.fromhex(args.salt)
    policy = SharePolicy(owner_hash, salt=salt, owner_public_key=owner_public_key)
    index_path = os.path.join(spool.root, "state", f"sync-{args.share}.ndb")
    if os.path.exists(index_path):
        with open(index_path) as handle:
            index = SyncIndex.parse(handle.read())
        # the persisted header records the saving node's name; this node's
        # own counter key must be its own --node name
        index.node = args.node
    else:
        index = SyncIndex(share=args.share, root=args.share_root, node=args.node)
    if args.max_file_bytes is not None:
        # explicit CLI policy wins over the persisted header, and the next
        # persist() records the override
        index.max_file_bytes = args.max_file_bytes
    engine = SyncEngine(index, args.share_root, persist_path=index_path)
    peer_hash = bytes.fromhex(args.peer) if args.peer else None
    handlers = build_handlers(engine, spool, authority, identity.hash)
    dispatcher = Dispatcher(spool, policy, handlers)
    transport = Transport(identity, spool, dispatcher)
    return spool, engine, dispatcher, transport, authority, identity, peer_hash


def run_daemon(args):
    import RNS

    if args.rns_config:
        RNS.Reticulum(args.rns_config)
    else:
        RNS.Reticulum()

    spool, engine, dispatcher, transport, authority, identity, peer_hash = build_node(args)
    transport.announce()
    print(f"rrcpd: announcing {transport.destination_hash.hex()}", file=sys.stderr)

    next_scan = 0.0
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
                    print(f"rrcpd: {exc}", file=sys.stderr)
                next_connect = now + 5
            if transport.links and now >= next_scan:
                result = engine.scan()
                if result.changed and peer_hash:
                    payload = engine.build_push_delta(result.changed)
                    if payload:
                        _enqueue_delta(
                            spool, authority, identity.hash, peer_hash, engine.index.share, payload
                        )
                        print(f"rrcpd: queued {len(result.changed)} changed entries", file=sys.stderr)
                elif result.changed:
                    print(
                        "rrcpd: local changes pending but no --peer configured; "
                        "run with --peer to push proactively",
                        file=sys.stderr,
                    )
                if peer_hash:
                    # a periodic manifest keeps both sides discovering
                    # one-sided changes even without local edits; each
                    # carries fresh base_seq/new_seq args so §5 replay
                    # dedup never swallows it
                    spool.enqueue(
                        manifest_envelope(engine, authority, identity.hash, peer_hash)
                    )
                next_scan = now + args.interval
            if transport.links:
                for link in list(transport.links):
                    transport.drain(link)
            time.sleep(0.2)
    except KeyboardInterrupt:
        print("rrcpd: shutting down", file=sys.stderr)


def manifest_envelope(engine, authority, identity_hash, peer_hash, ttl=DEFAULT_TTL, now=None):
    """Build one proactive sync-manifest job toward *peer_hash*.

    The share ``seq`` is bumped and echoed as ``base_seq``/``new_seq``
    args (SPEC.md §3.1 example), so every manifest carries a distinct
    payload: §5 replay deduplication would otherwise drop identical
    periodic manifests before the receiver re-compares version vectors,
    and one-sided peer edits would never be discovered.
    """
    if now is None:
        now = int(time.time())
    if callable(now):
        now = int(now())
    base_seq = engine.index.seq
    engine.index.bump_seq()
    engine.persist()
    return Envelope(
        {
            "v": "1",
            "id": uuid.uuid4().hex[:8],
            "grade": "A",
            "src": identity_hash.hex(),
            "dst": peer_hash.hex(),
            "created": str(now),
            "ttl": str(ttl),
            "cmd": "sync-manifest",
            "args": f"share={engine.index.share} base_seq={base_seq} new_seq={engine.index.seq}",
            "cap": authority.mint(RELATION_WRITE, identity_hash),
        },
        engine.manifest_payload(),
    )


def _enqueue_delta(spool, authority, identity_hash, peer_hash, share, payload):
    envelope = Envelope(
        {
            "v": "1",
            "id": uuid.uuid4().hex[:8],
            "grade": "G",
            "src": identity_hash.hex(),
            "dst": peer_hash.hex(),
            "created": str(int(time.time())),
            "ttl": str(DEFAULT_TTL),
            "cmd": "sync-delta",
            "args": f"share={share}",
            "cap": authority.mint(RELATION_WRITE, identity_hash),
        },
        payload,
    )
    spool.enqueue(envelope)
    return envelope


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="rrcpd",
        description="RRCP spool scheduler, transport daemon, and execution dispatcher",
    )
    parser.add_argument("--spool", required=True, help="spool directory root")
    parser.add_argument("--share", required=True, help="share name (Dacar object rrcp:sync:<share>)")
    parser.add_argument("--share-root", required=True, help="local directory to synchronize")
    parser.add_argument("--node", required=True, help="this node's name in version vectors")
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
        help="provisioned grant token (repeat: read=, write=, execute=)",
    )
    parser.add_argument("--salt", required=True, help="namespace salt (hex)")
    parser.add_argument("--peer", help="peer transport destination hash (hex); enables one-hop sync")
    parser.add_argument("--rns-config", help="RNS config directory (default: standard location)")
    parser.add_argument("--interval", type=int, default=30, help="scan interval seconds")
    parser.add_argument(
        "--max-file-bytes",
        type=int,
        default=None,
        help="per-file size cap (default: index value or 65536); raise to include attachments",
    )
    args = parser.parse_args(argv)

    if args.peer and len(args.peer) != 32:
        parser.error("--peer must be a 32-hex-char transport destination hash")
    try:
        bytes.fromhex(args.salt)
    except ValueError:
        parser.error("--salt must be hex")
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

    run_daemon(args)


if __name__ == "__main__":
    main()
