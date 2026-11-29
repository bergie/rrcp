"""Hop-by-hop custody acknowledgements — SPEC.md §4.2, §3.1.

Two administrative records ride the protocol itself:

* ``cmd=rrcp-ccs`` (grade ``0``) — Compressed Custody Signals, emitted by
  a receiver after processing an inbound custody job so the sender can
  clear its ``custody/`` queue.
* ``cmd=rrcp-report`` (grade ``0``) — disposition reports for jobs that
  carry the ``report-deliv`` (delivery) or ``report-del`` (deletion)
  flags (§3.1).

Both are infrastructure commands (``auth.INFRASTRUCTURE_COMMANDS``): they
need no user capability, and they are never themselves acknowledged —
a CCS answered with another CCS would recurse forever.
"""

import re
import time
import uuid

from .auth import INFRASTRUCTURE_COMMANDS
from .envelope import Envelope, _HASH32_RE

_ID_RE = re.compile(r"^[0-9a-f]{8}$")

#: One week, matching the §3.1 daemon default ttl for daemon-issued jobs.
RECORD_TTL = 604800

#: Payload ``cap`` placeholder for administrative records. Infrastructure
#: commands skip Dacar verification by design (§5), so no real grant is
#: minted for them — but the header field itself is required (§3.1).
INFRASTRUCTURE_CAP = "none"


def ccs_payload(accepted, rejected):
    """Serialize a Compressed Custody Signal record (§4.2 example).

    ``accepted`` is a list of 8-hex job ids; ``rejected`` is a list of
    ``(job_id, reason)`` pairs. Reason tokens are lowercase-hyphenated
    (they come from the dispatcher pipeline), so no quoting is needed.
    Empty lines are omitted.
    """
    lines = []
    if accepted:
        lines.append("accepted=" + ",".join(accepted))
    if rejected:
        lines.append(
            "rejected=" + ",".join(f"{job_id}:{reason}" for job_id, reason in rejected)
        )
    return "".join(line + "\n" for line in lines).encode()


def parse_ccs(payload):
    """Parse a CCS payload into ``(accepted, rejected)``.

    Malformed entries are skipped rather than raising: a CCS is an
    administrative record, and dropping one id from reconciliation only
    delays its custody cleanup until the next retry cycle. Returns
    ``(accepted_ids, rejected_pairs)``.
    """
    accepted, rejected = [], []
    for line in payload.decode("utf-8", errors="replace").split("\n"):
        key, eq, value = line.partition("=")
        if not eq:
            continue
        if key == "accepted":
            accepted.extend(token for token in value.split(",") if _ID_RE.match(token))
        elif key == "rejected":
            for token in value.split(","):
                job_id, _, reason = token.partition(":")
                if _ID_RE.match(job_id) and reason:
                    rejected.append((job_id, reason))
    return accepted, rejected


def report_payload(job_id, status_token):
    """Serialize one disposition report line (§3.1 REPORT_DELIVERY/DELETION)."""
    return f"job={job_id} status={status_token}\n".encode()


def build_record(cmd, identity_hash, dst_hash, payload, created, ttl):
    """Build one administrative record envelope (grade ``0``, no flags).

    *identity_hash* and *dst_hash* are the node's own identity hash and
    the recipient's routable destination hash — bytes or hex strings.
    """
    return Envelope(
        {
            "v": "1",
            "id": uuid.uuid4().hex[:8],
            "grade": "0",
            "src": identity_hash.hex() if isinstance(identity_hash, bytes) else identity_hash,
            "dst": dst_hash.hex() if isinstance(dst_hash, bytes) else dst_hash,
            "created": str(created),
            "ttl": str(ttl),
            "cmd": cmd,
            "cap": INFRASTRUCTURE_CAP,
        },
        payload,
    )


def build_report(job, status_token, identity_hash, ttl=RECORD_TTL, now=None):
    """Build a disposition report for *job* (an inbound :class:`Envelope`)."""
    if now is None:
        now = int(time.time())
    return build_record(
        "rrcp-report", identity_hash, bytes.fromhex(job.fields["src"]),
        report_payload(job.id, status_token), int(now), ttl,
    )


def emit_acknowledgements(spool, receipts, identity_hash, ttl=RECORD_TTL, now=None):
    """Turn dispatch receipts into CCS and disposition-report jobs.

    Called by convergence layers after dispatching ``rx/`` jobs. Custody
    receipts are grouped per sender destination into one CCS (§4.2 lists
    several ids in a single record); disposition reports are per job.
    Returns the enqueued envelopes.

    Infrastructure records never receive acknowledgements of their own.
    """
    if now is None:
        now = int(time.time())
    elif callable(now):
        now = int(now())
    now = int(now)
    groups = {}
    envelopes = []
    for receipt in receipts:
        if receipt.cmd in INFRASTRUCTURE_COMMANDS:
            continue
        if not _HASH32_RE.fullmatch(receipt.src):
            # malformed ingest junk (§4.3): no sender to acknowledge
            continue
        dst = receipt.sender_destination_hash
        if dst is None:
            # self-attested physical-media bearer (§4.3): address the
            # sender's identity hash, like every other reply job
            dst = bytes.fromhex(receipt.src)
        if receipt.custody:
            accepted, rejected = groups.setdefault(dst.hex(), ([], []))
            if receipt.status == "delivered":
                accepted.append(receipt.id)
            else:
                rejected.append((receipt.id, receipt.reason or receipt.status))
        if receipt.report_delivery and receipt.status == "delivered":
            envelopes.append(
                build_record(
                    "rrcp-report", identity_hash, dst,
                    report_payload(receipt.id, "delivered"), now, ttl,
                )
            )
        if receipt.report_deletion and receipt.status == "expired":
            envelopes.append(
                build_record(
                    "rrcp-report", identity_hash, dst,
                    report_payload(receipt.id, "expired"), now, ttl,
                )
            )
    for dst_hex in sorted(groups):
        accepted, rejected = groups[dst_hex]
        envelopes.append(
            build_record(
                "rrcp-ccs", identity_hash, bytes.fromhex(dst_hex),
                ccs_payload(accepted, rejected), now, ttl,
            )
        )
    for envelope in envelopes:
        spool.enqueue(envelope)
    return envelopes
