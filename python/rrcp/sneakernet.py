"""Sneakernet convergence layer — SPEC.md §4.3.

Removable media (USB stick, microSD) as a bearer: a courier carries
envelopes between nodes that share no network at all. The media is dumb —
plain files, no daemon, no Reticulum — and every RRCP implementation must
be able to ingest a stick written by any other, so the layout is part of
the interchange format:

    <mount>/rrcp/
    ├── in/          # envelopes addressed to nodes down-route
    ├── tmp/         # staging for atomic rename() onto in/
    └── delivered/   # zero-byte ingest ledger (envelope sha256 markers)

A mount operation runs in two phases:

**Unload** consumes every ``in/`` envelope addressed to one of this
node's destination hashes into ``rx/`` (verifying sha256 and the §8
ingest bound), marks ``delivered/`` so the stick never re-offers it, and
deletes expired envelopes and junk; envelopes addressed elsewhere stay
for later hops on a multi-drop route. The §5 dispatcher then runs with
``bearer=sneakernet`` — a self-attested physical-media bearer, so the
Dacar ``cap`` token is the entire security model.

**Load** drains eligible ``tx/`` jobs onto ``in/``: grade within the
bearer policy, not expired before courier ETA, not already in the
receiver's ``delivered/`` ledger, within the media budget. Custody-
flagged jobs move to ``custody/`` until the CCS returns on a later
trip; unflagged jobs are consumed like on any other bearer.

Authorization uses the envelope ``src`` (the dispatcher falls back to it
on self-attested bearers), so a stick-addressed job should carry
``dst=<peer identity hash>`` — the hash a peer knows offline — while
reply jobs from the dispatcher are automatically addressed back to the
triggering job's ``src``.
"""

import argparse
import hashlib
import os
import re
import sys
import time

from .auth import parse_caps
from .cli import build_core
from .envelope import MAX_ENVELOPE_BYTES, EnvelopeError, parse
from .grades import is_eligible
from .spool import SEEN_HORIZON_SECONDS

#: Ingest-ledger markers are 64-hex sha256 digests of the carried bytes.
_LEDGER_RE = re.compile(r"^[0-9a-f]{64}$")


class ExchangeError(Exception):
    """A sneakernet media operation failed."""


def in_dir(mount):
    """Envelopes on *mount* awaiting ingest by their addressed node."""
    return os.path.join(mount, "rrcp", "in")


def staging_dir(mount):
    """Crash-safe staging for loads onto *mount* (rename() target)."""
    return os.path.join(mount, "rrcp", "tmp")


def ledger_dir(mount):
    """Ingest ledger: ``delivered/<sha256-of-carried-bytes>`` markers."""
    return os.path.join(mount, "rrcp", "delivered")


def _ensure_media(mount):
    for path in (in_dir(mount), staging_dir(mount), ledger_dir(mount)):
        os.makedirs(path, exist_ok=True)


def _write_synced(path, data):
    """Write *data* durably (crash-safe staging, mirroring spool writes)."""
    with open(path, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


def _ledger_has(mount, digest):
    if not _LEDGER_RE.match(digest):
        raise ExchangeError(f"malformed ledger marker: {digest!r}")
    return os.path.exists(os.path.join(ledger_dir(mount), digest))


def _ledger_mark(mount, digest):
    if not _LEDGER_RE.match(digest):
        raise ExchangeError(f"malformed ledger marker: {digest!r}")
    path = os.path.join(ledger_dir(mount), digest)
    if not os.path.exists(path):
        with open(path, "ab"):
            pass


def _ledger_prune(mount, now, horizon=SEEN_HORIZON_SECONDS):
    """GC ledger markers older than *horizon*, mirroring ``seen/`` GC."""
    removed = []
    directory = ledger_dir(mount)
    for name in sorted(os.listdir(directory)):
        path = os.path.join(directory, name)
        try:
            mtime = os.path.getmtime(path)
        except OSError:
            continue
        if now - mtime > horizon:
            os.remove(path)
            removed.append(name)
    return removed


class UnloadResult:
    """Outcome of one unload phase (media → spool → §5 pipeline)."""

    def __init__(self):
        #: job ids ingested into this node's spool and dispatched
        self.ingested = []
        #: job ids addressed to other nodes, left for later hops
        self.carried = []
        #: unparseable/oversized/undigestable files consumed un-read
        self.junk = 0
        #: expired envelopes deleted from the media (§3.1)
        self.expired = 0
        #: receipts from the dispatcher run (bearer=sneakernet)
        self.receipts = []


class LoadResult:
    """Outcome of one load phase (tx/ → media)."""

    def __init__(self):
        #: job ids copied onto the media
        self.loaded = []
        #: job ids moved to ``custody/`` awaiting the return CCS
        self.custody = []
        self.skipped_ledger = 0
        self.skipped_grade = 0
        self.skipped_eta = 0
        self.skipped_budget = 0
        #: expired envelopes deleted from the media (§3.1)
        self.expired = 0


class Exchange:
    """The sneakernet CLA over one removable-media mount point.

    *spool* and *dispatcher* are the local node (dispatcher optional for
    pure relay usage). *self_hashes* lists this node's addressable
    destination hashes as bytes or hex (identity hash plus the
    ``rrcp.transport`` destination in the CLI wiring). *max_grade* and
    *max_bytes* are the §4.1 link-policy tuple for this bearer; a stick
    is the ultimate bulk bearer, so the defaults accept everything.
    """

    def __init__(
        self,
        spool,
        dispatcher=None,
        self_hashes=(),
        max_grade="z",
        max_bytes=None,
        now=None,
    ):
        self.spool = spool
        self.dispatcher = dispatcher
        self.self_hashes = frozenset(
            h.hex() if isinstance(h, (bytes, bytearray)) else str(h)
            for h in self_hashes
        )
        self.max_grade = max_grade
        self.max_bytes = max_bytes
        self._now = now

    def _time(self):
        if self._now is None:
            return int(time.time())
        if callable(self._now):
            return int(self._now())
        return int(self._now)

    def sync(self, mount, eta_seconds=0):
        """One courier visit: unload return traffic, then load outbound."""
        unloaded = self.unload(mount)
        loaded = self.load(mount, eta_seconds=eta_seconds)
        return unloaded, loaded

    def unload(self, mount):
        """Ingest the media's envelopes addressed to this node (§4.3)."""
        _ensure_media(mount)
        now = self._time()
        directory = in_dir(mount)
        result = UnloadResult()
        for name in sorted(os.listdir(directory)):
            if not name.endswith(".rrcp"):
                continue
            path = os.path.join(directory, name)
            try:
                with open(path, "rb") as handle:
                    data = handle.read()
            except OSError:
                continue
            if len(data) > MAX_ENVELOPE_BYTES:
                # oversized junk can only arrive by physical media; the
                # dispatcher consumes the same way once in rx/ (§4.3)
                os.remove(path)
                result.junk += 1
                continue
            try:
                envelope = parse(data)
            except EnvelopeError:
                os.remove(path)
                result.junk += 1
                continue
            if envelope.expired(now):
                # §3.1: any node holding a job past created + ttl MUST
                # delete it — the mounted media counts as held
                os.remove(path)
                result.expired += 1
                continue
            if envelope.fields["dst"] not in self.self_hashes:
                # addressed to a later hop on a multi-drop route
                result.carried.append(envelope.id)
                continue
            try:
                self.spool.receive(data)
            except EnvelopeError:
                # payload digest failure: a corrupted copy is worthless,
                # consume it so the stick does not carry it forever
                os.remove(path)
                result.junk += 1
                continue
            _ledger_mark(mount, hashlib.sha256(data).hexdigest())
            os.remove(path)
            result.ingested.append(envelope.id)
        if self.dispatcher is not None:
            result.receipts = self.dispatcher.process_rx(bearer="sneakernet")
        return result

    def load(self, mount, eta_seconds=0):
        """Drain eligible ``tx/`` jobs onto the media (§4.1 policy tuple).

        *eta_seconds* is the expected courier travel time: a job that
        expires before it could reach its recipient is not loaded, so a
        slow trip never delivers dead letters.
        """
        _ensure_media(mount)
        now = self._time()
        result = LoadResult()
        expired_from_tx = self.spool.purge_expired(now)
        result.expired += len(expired_from_tx)
        _ledger_prune(mount, now)
        result.expired += self._gc_media(mount, now)
        directory = in_dir(mount)
        budget = self.max_bytes
        for envelope, path in self.spool.jobs("tx"):
            if envelope.fields["dst"] in self.self_hashes:
                continue
            if not is_eligible(envelope.grade, self.max_grade):
                result.skipped_grade += 1
                continue
            if envelope.expired(now + eta_seconds):
                result.skipped_eta += 1
                continue
            try:
                with open(path, "rb") as handle:
                    data = handle.read()
            except OSError:
                continue
            digest = hashlib.sha256(data).hexdigest()
            if _ledger_has(mount, digest):
                # the recipient already took this job on an earlier trip
                result.skipped_ledger += 1
                continue
            if budget is not None and len(data) > budget:
                result.skipped_budget += 1
                continue
            staging = os.path.join(staging_dir(mount), envelope.filename)
            _write_synced(staging, data)
            os.replace(staging, os.path.join(directory, envelope.filename))
            if budget is not None:
                budget -= len(data)
            if envelope.has_flag("custody"):
                # keep the local copy until the CCS walks back (§4.2)
                self.spool.to_custody(envelope)
                result.custody.append(envelope.id)
            else:
                os.remove(path)
            result.loaded.append(envelope.id)
        return result

    def _gc_media(self, mount, now):
        """Delete expired envelopes riding the media; returns the count."""
        directory = in_dir(mount)
        expired = 0
        for name in sorted(os.listdir(directory)):
            if not name.endswith(".rrcp"):
                continue
            path = os.path.join(directory, name)
            try:
                with open(path, "rb") as handle:
                    envelope = parse(handle.read())
            except (OSError, EnvelopeError):
                continue
            if envelope.expired(now):
                os.remove(path)
                expired += 1
        return expired


def build_parser():
    parser = argparse.ArgumentParser(
        prog="rrcp-sneakernet",
        description="Exchange RRCP jobs over removable media (sneakernet CLA, SPEC.md §4.3)",
        epilog=(
            "One command per courier visit: ingest the stick's jobs for this"
            " node, dispatch them, and queue outbound jobs for the stick to"
            " carry. Share and authorization wiring match rrcpd."
        ),
    )
    parser.add_argument("mount", help="removable-media mount point (<mount>/rrcp/ is created)")
    parser.add_argument("--spool", required=True, help="spool directory root")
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
    parser.add_argument(
        "--peer",
        help="default transport destination hash for config shares (unused by"
        " this bearer; accepted for rrcpd wiring parity)",
    )
    parser.add_argument(
        "--config",
        help="multi-share config file with [share:NAME] sections (root required;"
        " optional peer, max_file_bytes, ignore)",
    )
    parser.add_argument("--share", help="one-share shorthand: share name (Dacar object rrcp:sync:<share>)")
    parser.add_argument(
        "--share-root", help="one-share shorthand: local directory to synchronize"
    )
    parser.add_argument(
        "--max-file-bytes",
        type=int,
        default=None,
        help="per-file size cap (default: index value or 65536)",
    )
    parser.add_argument(
        "--mode",
        choices=("sync", "unload", "load"),
        default="sync",
        help="sync = unload then load (default); unload = ingest only;"
        " load = queue outbound only",
    )
    parser.add_argument(
        "--eta-minutes",
        type=int,
        default=0,
        help="expected courier travel time; jobs expiring within it are not loaded",
    )
    parser.add_argument(
        "--for",
        dest="for_peer",
        metavar="DEST_HASH",
        help="aim this trip at a peer (32-hex identity hash): scan shares and"
        " queue each share's manifest and changed-content delta toward it"
        " before loading, so a sneakernet-only endpoint needs no daemon",
    )
    parser.add_argument(
        "--max-grade",
        default="z",
        help="lowest-priority grade this trip carries (default z = everything)",
    )
    parser.add_argument(
        "--max-bytes",
        type=int,
        default=None,
        help="media budget in bytes (default: unlimited)",
    )
    return parser


def _queue_trip_jobs(spool, mounts, identity_hash, for_hash):
    """Queue each share's manifest and changed content toward *for_hash*.

    The daemon-equivalent of a scan interval, done once per trip: scan
    the share, ship changed content proactively (a sneakernet round trip
    is too expensive to spend on a pull), and always enqueue a manifest
    so the peer discovers one-sided local edits.
    """
    import uuid

    from . import Envelope
    from .auth import RELATION_WRITE
    from .cli import DEFAULT_TTL, manifest_envelope

    now = int(time.time())
    for mount in mounts.values():
        result = mount.engine.scan()
        if result.changed:
            payload = mount.engine.build_push_delta(result.changed)
            if payload:
                spool.enqueue(
                    Envelope(
                        {
                            "v": "1",
                            "id": uuid.uuid4().hex[:8],
                            "grade": "G",
                            "src": identity_hash.hex(),
                            "dst": for_hash.hex(),
                            "created": str(now),
                            "ttl": str(DEFAULT_TTL),
                            "cmd": "sync-delta",
                            "args": f"share={mount.share}",
                            "cap": mount.authority.mint(RELATION_WRITE, identity_hash),
                        },
                        payload,
                    )
                )
        spool.enqueue(
            manifest_envelope(mount.engine, mount.authority, identity_hash, for_hash, now=now)
        )


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    import RNS

    if args.max_grade and (
        len(args.max_grade) != 1
        or not ("0" <= args.max_grade <= "9" or "A" <= args.max_grade <= "Z" or "a" <= args.max_grade <= "z")
    ):
        parser.error("--max-grade must be a single priority-grade character")
    try:
        bytes.fromhex(args.salt)
    except ValueError:
        parser.error("--salt must be hex")
    if args.for_peer:
        try:
            for_hash = bytes.fromhex(args.for_peer)
        except ValueError:
            parser.error("--for must be hex")
        if len(for_hash) != 16:
            parser.error("--for must be a 32-hex-char destination hash")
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
    if args.eta_minutes < 0:
        parser.error("--eta-minutes must not be negative")
    if args.max_bytes is not None and args.max_bytes < 0:
        parser.error("--max-bytes must not be negative")

    identity = RNS.Identity.from_file(args.identity)
    transport_destination = RNS.Destination.hash_from_name_and_identity(
        "rrcp.transport", identity
    )
    spool, mounts, dispatcher = build_core(args, identity.hash, identity=identity)
    if args.for_peer:
        _queue_trip_jobs(spool, mounts, identity.hash, bytes.fromhex(args.for_peer))
    exchange = Exchange(
        spool,
        dispatcher,
        self_hashes=(identity.hash, transport_destination),
        max_grade=args.max_grade,
        max_bytes=args.max_bytes,
    )

    if args.mode in ("sync", "unload"):
        unloaded = exchange.unload(args.mount)
        print(
            f"rrcp-sneakernet: ingested {len(unloaded.ingested)},"
            f" carried {len(unloaded.carried)}, junk {unloaded.junk},"
            f" expired {unloaded.expired}, receipts {len(unloaded.receipts)}"
        )
    if args.mode in ("sync", "load"):
        loaded = exchange.load(args.mount, eta_seconds=args.eta_minutes * 60)
        print(
            f"rrcp-sneakernet: loaded {len(loaded.loaded)},"
            f" custody {len(loaded.custody)}, ledger-skip {loaded.skipped_ledger},"
            f" eta-skip {loaded.skipped_eta}, grade-skip {loaded.skipped_grade},"
            f" budget-skip {loaded.skipped_budget}, expired {loaded.expired}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
