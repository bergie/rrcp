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
import re
import sys
import time
import uuid

from . import Envelope
from .auth import (
    ProvisionedCaps,
    RELATION_EXECUTE,
    RELATION_READ,
    RELATION_WRITE,
    ShareAuthority,
    SharePolicy,
    load_owner,
    owner_hash_from_public_key,
    parse_caps,
)
from .content import ContentStore, ssrf_check_url, write_fetch_job
from .custody import parse_ccs
from .commands.lxm import build_lxm_handler
from .dispatcher import Dispatcher
from .spool import Spool
from .sync.engine import SyncEngine
from .sync.index import SyncIndex

DEFAULT_TTL = 604800  #: one week (§3.1)

#: Share names are slugs — they are Dacar object labels (``rrcp:sync:<share>``).
_SHARE_NAME_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z_-]*$")


class ShareMount:
    """One §6 named share wired into a daemon: its sync engine, the cap
    authority used to mint (or replay provisioned) tokens for it, and the
    proactive peer destination hash (bytes, or None for a passive node).
    """

    def __init__(self, engine, authority, peer=None):
        self.engine = engine
        self.authority = authority
        self.peer = peer

    @property
    def share(self):
        return self.engine.index.share


def parse_share_config(path):
    """Parse a multi-share daemon config: ``[share:NAME]`` INI sections.

    ``[share:NAME]`` sections carry: ``root`` (required, ``~`` expanded),
    ``peer`` (transport destination hash hex, overriding the global
    ``--peer``), ``max_file_bytes``, ``ignore`` (space-separated fnmatch
    patterns, §6.1), and ``caps`` (space-separated ``relation=TOKEN``
    provisions, overriding the global ``[caps]`` defaults for the
    relations they name; relations not named keep the global token).

    A ``[caps]`` section carries default provisioned tokens for every
    share: ``read``, ``write``, and ``execute`` keys (the same relations
    the ``--cap`` flag labels). This lets an owner pin one wildcard
    token once instead of repeating it per share.

    Share names are slugs — they are Dacar object labels.

    Returns ``({share: options}, global_caps)`` in file order.
    """
    import configparser

    from .sync.index import ShareIndexError

    parser = configparser.ConfigParser()
    try:
        with open(path) as handle:
            parser.read_file(handle, source=path)
    except (OSError, configparser.Error) as exc:
        raise ValueError(f"unreadable share config {path}: {exc}") from exc

    global_caps = {}
    if parser.has_section("caps"):
        for relation, token in parser.items("caps"):
            if relation not in (RELATION_READ, RELATION_WRITE, RELATION_EXECUTE):
                raise ValueError(f"[caps] unknown relation {relation!r} in {path}")
            token = token.strip()
            if not token:
                raise ValueError(f"[caps] {relation} is empty in {path}")
            global_caps[relation] = token

    shares = {}
    for section in parser.sections():
        if section == "caps":
            continue
        if not section.startswith("share:"):
            raise ValueError(
                f"unexpected section [{section}] in {path}: only [share:NAME] and [caps]"
            )
        name = section[len("share:") :]
        if not name or not _SHARE_NAME_RE.match(name):
            raise ValueError(f"malformed share name {name!r} in {path}: slugs only")
        if name in shares:
            raise ValueError(f"duplicate share {name!r} in {path}")
        options = dict(parser.items(section))
        if not options.get("root"):
            raise ValueError(f"share {name!r} in {path} is missing root")
        if "peer" in options:
            try:
                peer = bytes.fromhex(options["peer"])
            except ValueError:
                raise ValueError(f"share {name!r} peer must be hex in {path}") from None
            if len(peer) != 16:
                raise ValueError(f"share {name!r} peer must be a 32-hex-char hash in {path}")
        if "max_file_bytes" in options and not options["max_file_bytes"].isdigit():
            raise ValueError(f"share {name!r} max_file_bytes must be an integer in {path}")
        if "caps" in options:
            caps = {}
            for entry in options["caps"].split():
                if "=" not in entry:
                    raise ValueError(
                        f"share {name!r} caps entries must be relation=TOKEN in {path}"
                    )
                relation, token = entry.split("=", 1)
                if not relation or not token:
                    raise ValueError(
                        f"share {name!r} caps entries must be relation=TOKEN in {path}"
                    )
                if relation not in (RELATION_READ, RELATION_WRITE, RELATION_EXECUTE):
                    raise ValueError(
                        f"share {name!r} caps has unknown relation {relation!r} in {path}"
                    )
                if relation in caps:
                    raise ValueError(f"share {name!r} repeats relation {relation!r} in {path}")
                caps[relation] = token
            options["caps"] = caps
        else:
            options["caps"] = {}
        shares[name] = options
    if not shares:
        raise ValueError(f"no [share:NAME] sections in {path}")
    return shares, global_caps


def build_handlers(mounts, spool, identity_hash, policy=None, identity=None, ttl=DEFAULT_TTL, now=None, content_store=None, fetch_inbox=None):
    """Return the allowlisted §6.2 handlers wired to reply-job enqueueing.

    *mounts* maps share name to :class:`ShareMount`. Handlers route by
    the envelope's ``share`` arg — the §6 named-share dispatch: an
    unknown share is rejected, and the §5 Dacar authorization has
    already evaluated the job against the claimed ``rrcp:sync:<share>``.

    When *policy* and *identity* are provided the §9 ``cmd=lxm``
    sealed-paper handler is also allowlisted: it unseals with the node's
    own RNS identity and merges verified deltas into *policy*.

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

    def enqueue(mount, cmd, grade, payload, relation, dst_hash):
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
                "args": f"share={mount.engine.index.share}",
                "cap": mount.authority.mint(relation, identity_hash),
            },
            payload,
        )
        spool.enqueue(envelope)

    def sender_destination(envelope, context):
        """Routable destination for a reply to *envelope*, when known."""
        if context and context.get("sender_destination_hash"):
            return context["sender_destination_hash"]
        return bytes.fromhex(envelope.fields["src"])

    def mount_for(args):
        """Route a job to its mounted share, rejecting unknown ones.

        The dispatcher authorizes against the object the *envelope*
        claims (``rrcp:sync:<share>``), so a peer with a legitimate
        write grant on one mounted share could otherwise push into a
        different mounted share. Every job must name a share this node
        actually mounts.
        """
        claimed = args.get("share")
        mount = mounts.get(claimed)
        if mount is None:
            mounted = ", ".join(sorted(mounts)) or "none"
            raise ValueError(f"share mismatch: this node mounts {mounted}, not {claimed!r}")
        return mount

    def sync_manifest(envelope, args, context=None):
        mount = mount_for(args)
        engine = mount.engine
        decision = engine.receive_manifest(envelope.payload)
        reply_to = sender_destination(envelope, context)
        if decision.pull:
            pull_payload = ("\n".join(decision.pull) + "\n").encode()
            enqueue(mount, "sync-pull", "A", pull_payload, RELATION_READ, reply_to)
        if decision.delta:
            enqueue(mount, "sync-delta", "G", decision.delta, RELATION_WRITE, reply_to)
        if not args.get("no_ack"):
            # answer with our own manifest so the sender discovers local-
            # only edits; flagged no_ack=1 so the exchange terminates.
            # A read-only mount cannot mint the reply's write cap: skip
            # the reply (the pull/delta answers above already went out).
            try:
                reply = manifest_envelope(
                    engine, mount.authority, identity_hash, reply_to, now=_time()
                )
            except KeyError:
                pass
            else:
                reply.fields["args"] += " no_ack=1"
                spool.enqueue(reply)

    def sync_pull(envelope, args, context=None):
        mount = mount_for(args)
        paths = [path for path in envelope.payload.decode("utf-8").split("\n") if path]
        delta = mount.engine.build_pull_delta(paths)
        if delta:
            enqueue(
                mount,
                "sync-delta",
                "G",
                delta,
                RELATION_WRITE,
                sender_destination(envelope, context),
            )

    def sync_delta(envelope, args, context=None):
        mount = mount_for(args)
        mount.engine.apply_delta(envelope.payload)

    def rrcp_ccs(envelope, args, context=None):
        """Reconcile our ``custody/`` queue against a received CCS (§4.2).

        Only jobs actually addressed to the CCS sender are cleared, so a
        hostile peer cannot wave away custody for jobs bound elsewhere:
        the custody envelope's ``dst`` must match the attested sender's
        transport destination hash (link bearers) or the CCS ``src``
        (self-attested physical-media bearers, §4.3). Terminal
        rejections clear the queue too — retrying a cap-denied or
        handler-error job is pointless.
        """
        sender_hash = context.get("sender_hash") if context else None
        if sender_hash is not None and envelope.fields["src"] != sender_hash.hex():
            # the record did not originate with the peer that sent it
            return
        if context and context.get("sender_destination_hash"):
            dst_hex = context["sender_destination_hash"].hex()
        else:
            dst_hex = envelope.fields["src"]
        accepted, rejected = parse_ccs(envelope.payload)
        wanted = set(accepted) | {job_id for job_id, _ in rejected}
        ours = {
            job.id
            for job, _ in spool.jobs("custody")
            if job.fields["dst"] == dst_hex and job.id in wanted
        }
        spool.clear_custody(ours)

    def rrcp_report(envelope, args, context=None):
        """Accept a disposition report (§3.1). The dispatcher's xferlog
        already accounts the record; nothing further to do."""

    def content_sync_handler(envelope, args, context=None):
        """Apply a content-sync batch into the local content store
        (profiles/content-sync.md §4.1); the §5 authorization has already
        verified the sender's write grant on the collection object."""
        stats = content_store.apply_batch(envelope.payload)
        print(
            f"rrcpd: content-sync {stats['slots']} slots, {stats['items']} items,"
            f" {stats['articles']} articles, {stats['stale']} stale,"
            f" {stats['invalid']} invalid",
            file=sys.stderr,
        )

    def content_fetch_handler(envelope, args, context=None):
        """The §4.3 demand-driven fetch: the §5 execute authorization has
        already run; SSRF-guard the URL and drop a validated job file
        into the gateway's inbox — never an envelope (D14). Fulfillment
        is asynchronous: the result arrives as ordinary content-sync
        delivery."""
        url = (args or {}).get("url", "")
        kind = (args or {}).get("kind", "article")
        ssrf_check_url(url)
        path = write_fetch_job(fetch_inbox, url, kind)
        print(
            f"rrcpd: content-fetch queued {url} as {os.path.basename(path)}",
            file=sys.stderr,
        )

    return {
        "sync-manifest": sync_manifest,
        "sync-pull": sync_pull,
        "sync-delta": sync_delta,
        "rrcp-ccs": rrcp_ccs,
        "rrcp-report": rrcp_report,
        **(
            {
                "content-sync": content_sync_handler,
            }
            if content_store is not None
            else {}
        ),
        **(
            {
                "content-fetch": content_fetch_handler,
            }
            if fetch_inbox is not None
            else {}
        ),
        **(
            {
                "lxm": build_lxm_handler(policy, identity),
            }
            if policy is not None and identity is not None
            else {}
        ),
    }


def build_authorities(args, identity_hash, share_names, global_caps=None, share_caps=None):
    """Resolve per-share cap authorities from either ``--owner-key`` (an
    RNS identity file, minting its own grants) or ``--owner-public-key``
    plus provisioned ``--cap`` tokens (a peer that holds only grants).

    ``--cap`` provisions are share-labeled (``notes/write=TOKEN``);
    unlabeled provisions (``write=TOKEN``) are only accepted when
    exactly one share is mounted. When a share config is in use,
    *global_caps* (the ``[caps]`` defaults) and *share_caps* (per-share
    ``caps`` overrides, ``{share: {relation: token}}``) are merged in
    beneath the CLI tokens: per-share config overrides global config,
    CLI tokens override config. Returns ``(authorities, owner_hash,
    owner_public_key)`` where *authorities* maps share name to an object
    satisfying the :class:`~rrcp.auth.ShareAuthority` minting interface.
    """
    salt = bytes.fromhex(args.salt)
    if args.owner_key:
        owner_identity, owner_hash = load_owner(args.owner_key)
        authorities = {
            share: ShareAuthority(share, owner_identity, salt=salt)
            for share in share_names
        }
        return authorities, owner_hash, owner_identity.sig_pub_bytes
    unlabeled, labeled = parse_caps(getattr(args, "cap", None))
    owner_public_key = bytes.fromhex(args.owner_public_key)
    # --owner-public-key is the full 64-byte RNS public key (so the issuer
    # hash is derivable); the keyring pins its Ed25519 half
    owner_hash = owner_hash_from_public_key(owner_public_key)
    signing_key = owner_public_key[32:]
    if unlabeled and len(share_names) > 1:
        raise ValueError(
            "unlabeled --cap tokens are ambiguous with multiple shares;"
            " label them share/relation=TOKEN"
        )
    authorities = {}
    global_caps = global_caps or {}
    share_caps = share_caps or {}
    for share in share_names:
        caps = dict(global_caps)
        caps.update(share_caps.get(share, {}))
        caps.update(labeled.get(share, {}))
        if unlabeled and len(share_names) == 1:
            for relation, token in unlabeled.items():
                caps.setdefault(relation, token)
        authorities[share] = ProvisionedCaps(
            owner_hash,
            salt,
            signing_key,
            identity_hash,
            share=share,
            caps=caps,
        )
    return authorities, owner_hash, signing_key


def _build_engine(spool, share, root, node_name, max_file_bytes=None):
    """Load or create one share's index and sync engine (§6.1 state)."""
    root = os.path.expanduser(root)
    os.makedirs(root, exist_ok=True)
    index_path = os.path.join(spool.root, "state", f"sync-{share}.ndb")
    if os.path.exists(index_path):
        with open(index_path) as handle:
            index = SyncIndex.parse(handle.read())
        # the persisted header records the saving node's name; this node's
        # own counter key must be its own --node name
        index.node = node_name
    else:
        index = SyncIndex(share=share, root=root, node=node_name)
    if max_file_bytes is not None:
        # explicit policy wins over the persisted header, and the next
        # persist() records the override
        index.max_file_bytes = max_file_bytes
    return SyncEngine(index, root, persist_path=index_path)


def build_mounts(args, spool, identity_hash):
    """Wire the share set: from ``--config`` (multi-share) or the
    ``--share``/``--share-root`` one-share shorthand.

    Returns ``(mounts, owner_hash, owner_public_key)`` where *mounts* is
    the ``{share: ShareMount}`` map the handlers route over.
    """
    if args.config:
        share_options, config_global_caps = parse_share_config(args.config)
        config_share_caps = {
            share: options["caps"] for share, options in share_options.items() if options["caps"]
        }
    else:
        share_options = {args.share: {"root": args.share_root}}
        config_global_caps = None
        config_share_caps = None
    share_names = list(share_options)
    authorities, owner_hash, owner_public_key = build_authorities(
        args,
        identity_hash,
        share_names,
        global_caps=config_global_caps,
        share_caps=config_share_caps,
    )
    default_peer = bytes.fromhex(args.peer) if args.peer else None
    mounts = {}
    for share, options in share_options.items():
        max_file_bytes = options.get("max_file_bytes")
        if max_file_bytes is not None:
            max_file_bytes = int(max_file_bytes)
        elif args.config is None and args.max_file_bytes is not None:
            max_file_bytes = args.max_file_bytes
        engine = _build_engine(spool, share, options["root"], args.node, max_file_bytes)
        if "ignore" in options:
            engine.index.ignore = tuple(options["ignore"].split(" "))
        peer = options.get("peer")
        mounts[share] = ShareMount(
            engine,
            authorities[share],
            peer=bytes.fromhex(peer) if peer else default_peer,
        )
    return mounts, owner_hash, owner_public_key


def build_core(args, identity_hash, identity=None):
    """Wire spool, share mounts, share policy, and dispatcher (§5/§6).

    Shared by the ``rrcpd`` daemon (:func:`build_node`) and the
    ``rrcp-sneakernet`` CLI: the same Dacar-enforcing handler set, with
    or without an RNS convergence layer attached. When the node's RNS
    *identity* is provided (both callers have it) the §9 ``cmd=lxm``
    handler is allowlisted too.
    """
    import RNS

    from .provisioning import policy_from_spool

    if identity is None:
        identity = RNS.Identity.from_file(args.identity)
    spool = Spool(args.spool)
    mounts, owner_hash, owner_public_key = build_mounts(args, spool, identity_hash)
    salt = bytes.fromhex(args.salt)
    # the spool's provisioning pair (§9.4) wins over CLI arguments when
    # present: the state files are the durable out-of-band provisioning
    policy = policy_from_spool(
        args.spool,
        owner_hash=owner_hash,
        salt=salt,
        owner_public_key=owner_public_key,
        identity_hash=identity_hash,
    )
    content_root = getattr(args, "content_root", None) or os.path.join(args.spool, "content")
    content_store = ContentStore(content_root, now=getattr(args, "now", None))
    fetch_inbox = getattr(args, "fetch_inbox", None)
    handlers = build_handlers(
        mounts,
        spool,
        identity_hash,
        policy=policy,
        identity=identity,
        content_store=content_store,
        fetch_inbox=fetch_inbox,
    )
    dispatcher = Dispatcher(spool, policy, handlers)
    return spool, mounts, dispatcher


def build_node(args):
    """Wire spool, mounts, dispatcher, and transport from CLI arguments."""
    import RNS

    from .transport import Transport

    identity = RNS.Identity.from_file(args.identity)
    spool, mounts, dispatcher = build_core(args, identity.hash, identity=identity)
    transport = Transport(identity, spool, dispatcher, stamps=not args.no_stamps)
    return spool, mounts, dispatcher, transport, identity


def run_daemon(args):
    import RNS

    if args.rns_config:
        RNS.Reticulum(args.rns_config)
    else:
        RNS.Reticulum()

    spool, mounts, dispatcher, transport, identity = build_node(args)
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
                # Announce every five minutes: RNS path entries live for
                # hours, and re-announcing on every dial cycle (5s) hammers
                # every receiver's announce rate table until announces are
                # rate-blocked — after which paths expire with no refresh
                # ever arriving, and new peers cannot dial in at all.
                next_announce = now + 300
            if now >= next_seen_prune:
                spool.prune_seen(int(time.time()))
                next_seen_prune = now + 3600
            if now >= next_connect:
                for mount in mounts.values():
                    if mount.peer is None:
                        continue
                    # multi-peer nodes dial each peer independently: an
                    # established link to one peer must not suppress
                    # dials to the others, and a pending dial (within
                    # the retry window) needs no spam
                    if transport.has_link_to(mount.peer):
                        continue
                    if transport.recently_dialled(mount.peer):
                        continue
                    try:
                        transport.connect(mount.peer)
                    except ConnectionError as exc:
                        print(f"rrcpd: {exc}", file=sys.stderr)
                    break  # one dial per cycle; connects self-heal
                next_connect = now + 5
            if transport.links and now >= next_scan:
                for mount in mounts.values():
                    peer_hash = mount.peer
                    result = mount.engine.scan()
                    if result.changed and peer_hash:
                        payload = mount.engine.build_push_delta(result.changed)
                        if payload:
                            _enqueue_delta(
                                spool,
                                mount.authority,
                                identity.hash,
                                peer_hash,
                                mount.share,
                                payload,
                            )
                            print(
                                f"rrcpd: queued {len(result.changed)} changed entries"
                                f" for {mount.share}",
                                file=sys.stderr,
                            )
                    elif result.changed:
                        print(
                            f"rrcpd: local changes pending in {mount.share} but no --peer"
                            " configured; run with --peer to push proactively",
                            file=sys.stderr,
                        )
                    if peer_hash:
                        # a periodic manifest keeps both sides discovering
                        # one-sided changes even without local edits; each
                        # carries fresh base_seq/new_seq args so §5 replay
                        # dedup never swallows it
                        try:
                            spool.enqueue(
                                manifest_envelope(
                                    mount.engine, mount.authority, identity.hash, peer_hash
                                )
                            )
                        except KeyError:
                            # a read-only mount (no provisioned write cap)
                            # cannot send manifests; skipping keeps the
                            # daemon alive — discovery for such mounts is
                            # the writer's job
                            print(
                                f"rrcpd: {mount.share} is read-only; skipping proactive manifest",
                                file=sys.stderr,
                            )
                next_scan = now + args.interval
            if transport.links:
                transport.prune_dead_links()
                for link in list(transport.links):
                    transport.drain(link)
            # custody jobs unacknowledged past the retry timeout ride the
            # next drain again (§4.2); no link is needed to requeue them
            transport.retry_custody()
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
    parser.add_argument(
        "--config",
        help="multi-share config file with [share:NAME] sections (root required;"
        " optional peer, max_file_bytes, ignore)",
    )
    parser.add_argument(
        "--share", help="one-share shorthand: share name (Dacar object rrcp:sync:<share>)"
    )
    parser.add_argument(
        "--share-root", help="one-share shorthand: local directory to synchronize"
    )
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
        help="provisioned grant token (repeat: read=, write=, execute=,"
        " or share-labeled like notes/write=)",
    )
    parser.add_argument("--salt", required=True, help="namespace salt (hex)")
    parser.add_argument("--peer", help="peer transport destination hash (hex); enables one-hop sync")
    parser.add_argument("--rns-config", help="RNS config directory (default: standard location)")
    parser.add_argument(
        "--content-root",
        help="content-sync store root (default: <spool>/content); "
        "content-sync batches materialize here (profiles/content-sync.md §1)",
    )
    parser.add_argument(
        "--fetch-inbox",
        help="the gateway's spool/out/fetch directory: content-fetch jobs "
        "are validated (§6 SSRF guard) and dropped here as reader/fetch "
        ".msg files; without it content-fetch is not accepted",
    )
    parser.add_argument("--interval", type=int, default=30, help="scan interval seconds")
    parser.add_argument(
        "--no-stamps",
        action="store_true",
        help="opt out of RNS 1.6 announce proof-of-work (test/CI or pre-1.6 peers)",
    )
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
        salt = bytes.fromhex(args.salt)
    except ValueError:
        parser.error("--salt must be hex")
    if len(salt) != 32:
        parser.error("--salt must be 64 hex chars (32 bytes)")
    if bool(args.config) == bool(args.share or args.share_root):
        parser.error("configure shares with either --config or --share/--share-root, not both")
    if (args.share is None) != (args.share_root is None):
        parser.error("--share and --share-root go together")
    if args.config and args.max_file_bytes is not None:
        parser.error("--max-file-bytes is a one-share shorthand; set max_file_bytes per share in the config")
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
