"""Execution dispatcher — SPEC.md §5.

When a job lands in ``rx/`` the dispatcher runs the pipeline: dedup against
``seen/``, expiration, Dacar authorization of the ``cap`` token, allowlisted
handler execution, commit, and ``xferlog`` accounting. Arbitrary shell
execution is forbidden — only handlers explicitly registered for a ``cmd``
run, and share-scoped commands are rejected without a valid capability.
"""

import hashlib
import os
import sys
import threading
import time
import traceback

from .auth import AuthorizationError, authorization_target
from .envelope import MAX_ENVELOPE_BYTES
from .envelope import EnvelopeError
from .envelope import parse as parse_envelope


class _MalformedEnvelope:
    """Placeholder for an rx/ file that does not parse (§4.3 ingest junk)."""

    def __init__(self, name):
        self.id = name[: -len(".rrcp")] if name.endswith(".rrcp") else name
        self.fields = {"src": "-"}
        self.cmd = "-"
        self.grade = "-"

    def has_flag(self, flag):
        return False

    def sha256(self):
        return ""


class ArgumentError(ValueError):
    """Envelope ``args`` are malformed."""


class UnknownCommandError(KeyError):
    """No allowlisted handler exists for the command."""


class CommandRejected(RuntimeError):
    """A handler rejects the job; *reason* becomes the xferlog disposition.

    Handlers use this for terminal rejections that the dispatcher itself
    cannot judge (e.g. the §9 ``lxm`` handler's ``unseal-failed`` and
    ``title-denied``) — the same vocabulary the CCS/rejection records use.
    """

    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


#: Bearers whose carrier itself vouches for delivery integrity, so a
#: job's self-declared ``src`` field is acceptable as the authorization
#: identity: physical-media sneakernet and LXMF paper ingest (§4.3).
#: Over any link-based bearer the sender must instead be attested by the
#: convergence layer (link identity, §4.1) — caps are bearer tokens, so
#: an unattested ``src`` claim must never authorize a job.
SELF_ATTESTED_BEARERS = frozenset(("sneakernet", "paper"))


def parse_args(value):
    """Parse ``share=notes base_seq=41`` into a dict."""
    args = {}
    for token in (value or "").split(" "):
        if not token:
            continue
        key, sep, val = token.partition("=")
        if not sep or not key or key in args:
            raise ArgumentError(f"malformed args token: {token!r}")
        args[key] = val
    return args


class Receipt:
    """Outcome of processing one ``rx/`` job.

    ``status`` is one of ``delivered``, ``duplicate``, ``expired``, or
    ``rejected``; convergence layers turn receipts into Compressed Custody
    Signals and disposition reports (§4.2, §3.1 flags).
    """

    def __init__(
        self, envelope, status, reason=None, size=0, duration_ms=0, sender_destination_hash=None,
        paper=None,
    ):
        self.id = envelope.id
        self.src = envelope.fields["src"]
        self.cmd = envelope.cmd
        self.grade = envelope.grade
        self.status = status
        self.reason = reason
        self.size = size
        self.duration_ms = duration_ms
        self.custody = envelope.has_flag("custody")
        self.report_delivery = envelope.has_flag("report-deliv")
        self.report_deletion = envelope.has_flag("report-del")
        # the sender's routable transport destination hash, provided by
        # link-based convergence layers so CCS/report records reach the
        # peer instead of an unroutable identity hash
        self.sender_destination_hash = sender_destination_hash
        # for §9 cmd=lxm jobs the handler surfaces the unsealed paper
        # contents here: {"title", "source", "content"} — hosts whose
        # policy store lives above the dispatcher apply the same verified
        # operations themselves (§5 receipt, §9.1)
        self.paper = paper or {}

    def __repr__(self):
        detail = f" ({self.reason})" if self.reason else ""
        return f"<Receipt {self.id} {self.status}{detail}>"


class Dispatcher:
    """Consumes ``rx/`` jobs through the §5 pipeline.

    *handlers* maps ``cmd`` names to callables ``(envelope, args)``; this
    is the allowlist. *policy* is a :class:`~rrcp.auth.SharePolicy` and is
    mandatory — there is no unauthenticated dispatch path.
    """

    def __init__(self, spool, policy, handlers, now=None):
        self.spool = spool
        self.policy = policy
        self.handlers = dict(handlers)
        self._now = now
        # process_rx runs from both the daemon loop and RNS callback
        # threads; concurrent runs would race over the same rx/ files
        # (double handler execution, duplicate reply jobs, removal races)
        self._rx_lock = threading.Lock()

    def _time(self):
        if self._now is None:
            return int(time.time())
        if callable(self._now):
            return int(self._now())
        return int(self._now)

    def process_rx(self, bearer="-", now=None, sender_hash=None, sender_destination_hash=None):
        """Process every job currently in ``rx/``; returns receipts.

        Unlike ``tx/``, ``rx/`` may contain files that do not parse (they
        can arrive via sneakernet or a lenient carrier, §4.3); those are
        removed and reported as ``rejected:malformed-envelope``.
        ``sender_hash`` is the link-attested RNS Identity hash of the
        sender (§4.1 CLAs). Over link-based bearers it is mandatory:
        without it authorization fails with ``unauthenticated-sender``
        rather than falling back to the attacker-chosen ``src`` field.
        Only self-attested physical-media bearers (sneakernet, paper)
        fall back to ``src``.
        """
        receipts = []
        directory = os.path.join(self.spool.root, "rx")
        with self._rx_lock:
            for name in sorted(os.listdir(directory)):
                if not name.endswith(".rrcp"):
                    continue
                receipts.append(
                    self._process_path(
                        os.path.join(directory, name),
                        bearer,
                        now,
                        sender_hash,
                        sender_destination_hash,
                    )
                )
        return receipts

    def _process_path(self, path, bearer, now, sender_hash=None, sender_destination_hash=None):
        started = time.monotonic()
        now = self._time() if now is None else int(now)
        size = os.path.getsize(path)
        if size > MAX_ENVELOPE_BYTES:
            # files can land in rx/ past the ingest bound only via a
            # lenient sneakernet drop (§4.3); consume them without reading
            os.remove(path)
            duration_ms = int((time.monotonic() - started) * 1000)
            envelope = _MalformedEnvelope(os.path.basename(path))
            self._log(now, envelope, size, duration_ms, bearer, "rejected", "oversized-envelope")
            return Receipt(
                envelope, "rejected", reason="oversized-envelope", size=size, duration_ms=duration_ms
            )
        try:
            with open(path, "rb") as handle:
                envelope = parse_envelope(handle.read())
        except EnvelopeError:
            os.remove(path)
            duration_ms = int((time.monotonic() - started) * 1000)
            envelope = _MalformedEnvelope(os.path.basename(path))
            self._log(now, envelope, size, duration_ms, bearer, "rejected", "malformed-envelope")
            return Receipt(
                envelope, "rejected", reason="malformed-envelope", size=size, duration_ms=duration_ms
            )
        context = {"sender_hash": sender_hash, "sender_destination_hash": sender_destination_hash}
        status, reason = self._run(
            envelope, path, now, bearer, sender_hash, sender_destination_hash, context
        )
        duration_ms = int((time.monotonic() - started) * 1000)
        # every terminal state consumes the job from rx/
        os.remove(path)
        self._log(now, envelope, size, duration_ms, bearer, status, reason)
        return Receipt(
            envelope,
            status,
            reason=reason,
            size=size,
            duration_ms=duration_ms,
            sender_destination_hash=sender_destination_hash,
            paper=context.get("paper"),
        )

    def _run(
        self, envelope, path, now, bearer, sender_hash=None, sender_destination_hash=None,
        context=None,
    ):
        """The pipeline proper; returns ``(status, reason)``.

        *context* is the handler context being assembled — the same dict
        the allowlisted handler receives; handlers may deposit per-job
        receipt fields (the §9 unsealed paper) into it before commit."""

        # Replay marker: digest over the FULL serialized envelope, not just
        # the payload. A retransmitted job has byte-identical serialization
        # and is deduplicated; a new job that merely carries an identical
        # payload (e.g. a periodic sync-manifest, whose re-evaluation is the
        # point) is processed again — handlers are idempotent. Payload-only
        # markers were observed live to permanently swallow periodic
        # manifests, so one-sided peer edits were never discovered.
        marker = hashlib.sha256(envelope.serialize()).hexdigest()

        # 1. Deduplication (§5): replayed jobs get a duplicate ACK if the
        # sender asked for custody, and are dropped.
        if self.spool.has_seen(marker):
            return "duplicate", None

        # 2. Expiration check (§5): past created + ttl the job dies.
        if envelope.expired(now):
            return "expired", None

        cmd = envelope.cmd
        handler = self.handlers.get(cmd)
        if handler is None:
            return "rejected", "unknown-cmd"

        try:
            args = parse_args(envelope.fields.get("args", ""))
        except ArgumentError:
            return "rejected", "malformed-args"

        # 3. Dacar authorization (§5): every user command requires a valid
        # cap token — sync verbs for the exact relation they need on the
        # share, other commands an execute grant on rrcp:cmd:<cmd> —
        # granted to the authenticated sender (link identity when the CLA
        # provides one; the envelope src only on self-attested
        # physical-media bearers).
        try:
            target = authorization_target(cmd, args)
        except ValueError:
            return "rejected", "malformed-args"
        if target is not None:
            object_id, relation = target
            if sender_hash is None:
                if bearer not in SELF_ATTESTED_BEARERS:
                    return "rejected", "unauthenticated-sender"
                try:
                    sender_hash = bytes.fromhex(envelope.fields["src"])
                except ValueError:
                    return "rejected", "malformed-args"
            try:
                self.policy.authorize_object(
                    object_id, relation, envelope.fields.get("cap", ""), sender_hash
                )
            except AuthorizationError:
                return "rejected", "cap-denied"

        # 4. Allowlisted handler execution; handler failures are contained.
        # Handlers receive the connection context (link-attested sender
        # identity hash and the sender's transport destination hash) so
        # reply jobs are addressed to a routable destination.
        if context is None:
            context = {
                "sender_hash": sender_hash,
                "sender_destination_hash": sender_destination_hash,
            }
        try:
            handler(envelope, args, context)
        except CommandRejected as exc:
            return "rejected", exc.reason
        except Exception:  # pylint: disable=broad-except
            # contained, but never silent: an unlogged handler failure is
            # undiagnosable on a headless node
            sys.stderr.write(
                f"rrcpd: handler {cmd} failed on job {envelope.id}: "
                f"{traceback.format_exc(limit=0)}\n"
            )
            return "rejected", "handler-error"

        # 5. Commit: mark seen so replays are caught.
        self.spool.mark_seen(marker)
        return "delivered", None

    def _log(self, now, envelope, size, duration_ms, bearer, status, reason):
        """Append one audit line to ``state/xferlog`` (§5 accounting)."""
        status_token = status if not reason else f"{status}:{reason}"
        line = (
            f"{now} {envelope.fields['src']} {size} {duration_ms} {bearer} "
            f"{envelope.grade} {envelope.cmd} {status_token}\n"
        )
        with open(os.path.join(self.spool.root, "state", "xferlog"), "a") as handle:
            handle.write(line)
