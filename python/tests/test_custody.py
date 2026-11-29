import os
import tempfile
import threading
import unittest

from rrcp import Envelope, Receipt, ShareAuthority, SharePolicy, Spool
from rrcp.custody import (
    INFRASTRUCTURE_CAP,
    RECORD_TTL,
    build_record,
    build_report,
    ccs_payload,
    emit_acknowledgements,
    parse_ccs,
)
from rrcp.cli import build_handlers
from rrcp.transport import Transport
from tests.support import make_owner

SALT = bytes(range(32))


def peer_hex(seed=3):
    return bytes(range(seed, seed + 16)).hex()


def receipt(
    job_id,
    src,
    status,
    cmd="sync-delta",
    reason=None,
    custody=True,
    report_deliv=False,
    report_del=False,
    sender_destination_hash=None,
):
    envelope = Envelope(
        {
            "v": "1",
            "id": job_id,
            "grade": "G",
            "src": src,
            "dst": "8f3a1c9b2e4d7011aabbccddeeff0011",
            "created": "1795679520",
            "ttl": "3628800",
            "cmd": cmd,
            "cap": "none",
        }
    )
    flags = []
    if custody:
        flags.append("custody")
    if report_deliv:
        flags.append("report-deliv")
    if report_del:
        flags.append("report-del")
    if flags:
        envelope.fields["flags"] = ",".join(flags)
    return Receipt(
        envelope,
        status,
        reason=reason,
        sender_destination_hash=sender_destination_hash,
    )


def identity_hex(seed=1):
    return bytes(range(seed, seed + 16)).hex()


class CcsPayloadTests(unittest.TestCase):
    def test_accepted_and_rejected_lines(self):
        payload = ccs_payload(["019a4f12", "019a4f13"], [("019a4f14", "cap-denied")])
        self.assertEqual(
            payload, b"accepted=019a4f12,019a4f13\nrejected=019a4f14:cap-denied\n"
        )

    def test_accepted_only(self):
        self.assertEqual(ccs_payload(["019a4f12"], []), b"accepted=019a4f12\n")

    def test_empty_record_has_no_lines(self):
        self.assertEqual(ccs_payload([], []), b"")

    def test_parse_round_trip(self):
        payload = ccs_payload(["019a4f12"], [("019a4f14", "cap-denied")])
        accepted, rejected = parse_ccs(payload)
        self.assertEqual(accepted, ["019a4f12"])
        self.assertEqual(rejected, [("019a4f14", "cap-denied")])

    def test_parse_skips_malformed_entries(self):
        accepted, rejected = parse_ccs(b"accepted=x\nrejected=nocolon,019a4f14:expired\n")
        self.assertEqual(accepted, [])
        self.assertEqual(rejected, [("019a4f14", "expired")])


class EmissionTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.spool = Spool(os.path.join(self._tmp.name, "spool"))
        self.now = 1795680000

    def emitted(self):
        return [envelope for envelope, _ in self.spool.jobs("tx")]

    def test_custody_delivered_becomes_accepted_ccs(self):
        peer_dst = bytes.fromhex(peer_hex(4))
        emit_acknowledgements(
            self.spool,
            [receipt("019a4f12", peer_hex(), "delivered", sender_destination_hash=peer_dst)],
            identity_hex(),
            now=self.now,
        )
        envelopes = self.emitted()
        self.assertEqual(len(envelopes), 1)
        envelope = envelopes[0]
        self.assertEqual(envelope.cmd, "rrcp-ccs")
        self.assertEqual(envelope.grade, "0")
        self.assertEqual(envelope.fields["src"], identity_hex())
        self.assertEqual(envelope.fields["dst"], peer_hex(4))
        self.assertEqual(envelope.payload, b"accepted=019a4f12\n")
        self.assertEqual(envelope.fields["cap"], INFRASTRUCTURE_CAP)

    def test_rejections_listed_with_reason(self):
        peer_dst = bytes.fromhex(peer_hex(4))
        emit_acknowledgements(
            self.spool,
            [
                receipt("019a4f12", peer_hex(), "delivered", sender_destination_hash=peer_dst),
                receipt(
                    "019a4f13",
                    peer_hex(),
                    "rejected",
                    reason="cap-denied",
                    sender_destination_hash=peer_dst,
                ),
            ],
            identity_hex(),
            now=self.now,
        )
        envelope = self.emitted()[0]
        self.assertEqual(
            envelope.payload, b"accepted=019a4f12\nrejected=019a4f13:cap-denied\n"
        )

    def test_one_ccs_per_sender(self):
        emit_acknowledgements(
            self.spool,
            [
                receipt("019a4f12", peer_hex(3), "delivered", sender_destination_hash=bytes.fromhex(peer_hex(3))),
                receipt("019a4f13", peer_hex(3), "delivered", sender_destination_hash=bytes.fromhex(peer_hex(3))),
                receipt("019a4f14", peer_hex(5), "delivered", sender_destination_hash=bytes.fromhex(peer_hex(5))),
            ],
            identity_hex(),
            now=self.now,
        )
        envelopes = self.emitted()
        self.assertEqual(len(envelopes), 2)
        payloads = {envelope.fields["dst"]: envelope.payload for envelope in envelopes}
        self.assertEqual(
            payloads[peer_hex(3)], b"accepted=019a4f12,019a4f13\n"
        )
        self.assertEqual(payloads[peer_hex(5)], b"accepted=019a4f14\n")

    def test_non_custody_jobs_get_no_ccs(self):
        emit_acknowledgements(
            self.spool,
            [receipt("019a4f12", peer_hex(), "delivered", custody=False, sender_destination_hash=bytes.fromhex(peer_hex(4)))],
            identity_hex(),
            now=self.now,
        )
        self.assertEqual(self.emitted(), [])

    def test_infrastructure_records_never_acknowledged(self):
        # a CCS answered with another CCS would recurse forever
        emit_acknowledgements(
            self.spool,
            [receipt("019a4f12", peer_hex(), "delivered", cmd="rrcp-ccs", sender_destination_hash=bytes.fromhex(peer_hex(4)))],
            identity_hex(),
            now=self.now,
        )
        self.assertEqual(self.emitted(), [])

    def test_malformed_receipts_skipped(self):
        emit_acknowledgements(
            self.spool,
            [receipt("garbage-job", "-", "rejected")],
            identity_hex(),
            now=self.now,
        )
        self.assertEqual(self.emitted(), [])

    def test_fallback_addresses_sender_identity(self):
        # self-attested physical-media bearer: no transport destination
        # hash, so the record targets the sender identity hash (§4.3)
        emit_acknowledgements(
            self.spool,
            [receipt("019a4f12", peer_hex(), "delivered")],
            identity_hex(),
            now=self.now,
        )
        self.assertEqual(self.emitted()[0].fields["dst"], peer_hex())

    def test_report_deliv_emits_delivery_report(self):
        emit_acknowledgements(
            self.spool,
            [
                receipt(
                    "019a4f12",
                    peer_hex(),
                    "delivered",
                    custody=False,
                    report_deliv=True,
                    sender_destination_hash=bytes.fromhex(peer_hex(4)),
                )
            ],
            identity_hex(),
            now=self.now,
        )
        envelope = self.emitted()[0]
        self.assertEqual(envelope.cmd, "rrcp-report")
        self.assertEqual(envelope.payload, b"job=019a4f12 status=delivered\n")

    def test_report_del_emits_deletion_report_on_expiry(self):
        emit_acknowledgements(
            self.spool,
            [
                receipt(
                    "019a4f12",
                    peer_hex(),
                    "expired",
                    custody=True,
                    report_del=True,
                    sender_destination_hash=bytes.fromhex(peer_hex(4)),
                )
            ],
            identity_hex(),
            now=self.now,
        )
        envelopes = self.emitted()
        self.assertEqual(len(envelopes), 2)  # CCS + report
        report = [envelope for envelope in envelopes if envelope.cmd == "rrcp-report"][0]
        self.assertEqual(report.payload, b"job=019a4f12 status=expired\n")

    def test_expired_without_report_del_still_gets_ccs(self):
        emit_acknowledgements(
            self.spool,
            [receipt("019a4f12", peer_hex(), "expired", sender_destination_hash=bytes.fromhex(peer_hex(4)))],
            identity_hex(),
            now=self.now,
        )
        envelope = self.emitted()[0]
        self.assertEqual(envelope.cmd, "rrcp-ccs")
        self.assertEqual(envelope.payload, b"rejected=019a4f12:expired\n")

    def test_report_deliv_not_emitted_for_expired(self):
        emit_acknowledgements(
            self.spool,
            [
                receipt(
                    "019a4f12",
                    peer_hex(),
                    "expired",
                    custody=False,
                    report_deliv=True,
                    sender_destination_hash=bytes.fromhex(peer_hex(4)),
                )
            ],
            identity_hex(),
            now=self.now,
        )
        self.assertEqual(self.emitted(), [])

    def test_callable_now(self):
        emit_acknowledgements(
            self.spool,
            [receipt("019a4f12", peer_hex(), "delivered", sender_destination_hash=bytes.fromhex(peer_hex(4)))],
            identity_hex(),
            now=lambda: self.now + 5,
        )
        self.assertEqual(self.emitted()[0].fields["created"], str(self.now + 5))


class BuildReportTests(unittest.TestCase):
    def test_report_addresses_the_original_sender(self):
        envelope = Envelope(
            {
                "v": "1",
                "id": "019a4f12",
                "grade": "G",
                "src": peer_hex(),
                "dst": "8f3a1c9b2e4d7011aabbccddeeff0011",
                "created": "1795679520",
                "ttl": "3628800",
                "cmd": "sync-delta",
                "cap": "none",
            }
        )
        report = build_report(envelope, "expired", bytes.fromhex(identity_hex()), now=1795680000)
        self.assertEqual(report.cmd, "rrcp-report")
        self.assertEqual(report.fields["dst"], peer_hex())
        self.assertEqual(report.payload, b"job=019a4f12 status=expired\n")
        self.assertEqual(report.fields["created"], "1795680000")


class CustodySpoolTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.spool = Spool(os.path.join(self._tmp.name, "spool"))
        self.now = 1795680000

    def envelope(self, job_id="019a4f12", **overrides):
        fields = {
            "v": "1",
            "id": job_id,
            "grade": "G",
            "src": identity_hex(),
            "dst": peer_hex(),
            "created": "1795679520",
            "ttl": "3628800",
            "cmd": "sync-delta",
            "cap": "none",
        }
        fields.update(overrides)
        return Envelope(fields, b"payload")

    def test_clear_custody_removes_by_id(self):
        self.spool.enqueue(self.envelope())
        self.spool.to_custody(self.envelope())
        removed = self.spool.clear_custody(["019a4f12"])
        self.assertEqual(removed, ["019a4f12"])
        self.assertEqual(self.spool.jobs("custody"), [])

    def test_clear_custody_keeps_other_jobs(self):
        self.spool.enqueue(self.envelope("019a4f12"))
        self.spool.to_custody(self.envelope("019a4f12"))
        self.spool.enqueue(self.envelope("019a4f13"))
        self.spool.to_custody(self.envelope("019a4f13"))
        self.spool.clear_custody(["019a4f12"])
        self.assertEqual([envelope.id for envelope, _ in self.spool.jobs("custody")], ["019a4f13"])

    def test_retry_stale_custody_requeues_old_jobs(self):
        envelope = self.envelope()
        self.spool.enqueue(envelope)
        self.spool.to_custody(envelope)
        custody_path = os.path.join(self.spool.root, "custody", envelope.filename)
        stale = self.now - 400
        os.utime(custody_path, (stale, stale))
        retried = self.spool.retry_stale_custody(self.now, 300)
        self.assertEqual([item.id for item in retried], ["019a4f12"])
        # the custody copy is retained; the job is queued again in tx/
        self.assertEqual([item.id for item, _ in self.spool.jobs("tx")], ["019a4f12"])
        self.assertEqual(len(self.spool.jobs("custody")), 1)

    def test_retry_leaves_fresh_jobs_alone(self):
        envelope = self.envelope()
        self.spool.enqueue(envelope)
        self.spool.to_custody(envelope)
        self.assertEqual(self.spool.retry_stale_custody(self.now, 300), [])
        self.assertEqual(self.spool.jobs("tx"), [])


class FakeLink:
    """Enough of the RNS link surface for drain tests."""

    def __init__(self, destination_hash):
        self._destination_hash = destination_hash

    def get_remote_identity(self):
        return None  # patched away per test


class DrainCustodyTests(unittest.TestCase):
    """Drain's custody move, exercised with the RNS surface patched out."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.spool = Spool(os.path.join(self._tmp.name, "spool"))
        self.now = 1795680000
        self.peer_dst = peer_hex(4)

    def transport(self):
        transport = Transport.__new__(Transport)
        transport.identity = type("Identity", (), {"hash": bytes.fromhex(identity_hex())})()
        transport.spool = self.spool
        transport.dispatcher = None
        transport.max_grade = "z"
        transport.max_bytes = None
        transport.custody_retry = 300
        transport._now = self.now
        transport.links = []
        transport.events = []
        transport._drain_lock = threading.Lock()
        transport._app_name = "rrcp"
        transport._aspect = "transport"
        transport._remote_destination_hash = lambda link: bytes.fromhex(self.peer_dst)
        return transport

    def envelope(self, job_id="019a4f12", payload=b"x" * 400, flags=None, created="1795679520"):
        fields = {
            "v": "1",
            "id": job_id,
            "grade": "G",
            "src": identity_hex(),
            "dst": self.peer_dst,
            "created": created,
            "ttl": "3628800",
            "cmd": "sync-delta",
            "cap": "none",
        }
        if flags:
            fields["flags"] = flags
        return Envelope(fields, payload)

    def test_resource_send_moves_custody_flagged_job_to_custody(self):
        transport = self.transport()
        transport._send_resource = lambda link, data, timeout: True
        self.spool.enqueue(self.envelope(flags="custody"))
        transport.drain(FakeLink(self.peer_dst))
        self.assertEqual(self.spool.jobs("tx"), [])
        self.assertEqual([item.id for item, _ in self.spool.jobs("custody")], ["019a4f12"])

    def test_resource_send_without_custody_flag_deletes(self):
        transport = self.transport()
        transport._send_resource = lambda link, data, timeout: True
        self.spool.enqueue(self.envelope())
        transport.drain(FakeLink(self.peer_dst))
        self.assertEqual(self.spool.jobs("tx"), [])
        self.assertEqual(self.spool.jobs("custody"), [])

    def test_exec_ack_deletes_custody_flagged_job(self):
        # the synchronous link.request ack is itself the acceptance (§4.1)
        transport = self.transport()
        transport._request_exec = lambda link, data, timeout: b"accepted:019a4f12"
        self.spool.enqueue(self.envelope(payload=b"small", flags="custody"))
        transport.drain(FakeLink(self.peer_dst))
        self.assertEqual(self.spool.jobs("tx"), [])
        self.assertEqual(self.spool.jobs("custody"), [])

    def test_failed_resource_send_keeps_job_in_tx(self):
        transport = self.transport()
        transport._send_resource = lambda link, data, timeout: False
        self.spool.enqueue(self.envelope(flags="custody"))
        transport.drain(FakeLink(self.peer_dst))
        self.assertEqual([item.id for item, _ in self.spool.jobs("tx")], ["019a4f12"])
        self.assertEqual(self.spool.jobs("custody"), [])

    def test_expired_custody_job_purged_with_report(self):
        transport = self.transport()
        self.spool.enqueue(
            self.envelope(flags="custody,report-del", created="1792051199")
        )
        transport.drain(FakeLink(self.peer_dst))
        self.assertEqual(self.spool.jobs("custody"), [])
        reports = [envelope for envelope, _ in self.spool.jobs("tx")]
        # the report was enqueued after the purge in the same drain
        # (tx/ was empty, so the single job here is the report)
        self.assertEqual(len(reports), 1)
        self.assertEqual(reports[0].cmd, "rrcp-report")

    def test_too_large_for_max_bytes_stays_queued(self):
        transport = self.transport()
        transport.max_bytes = 10
        transport._send_resource = lambda link, data, timeout: True
        self.spool.enqueue(self.envelope(flags="custody"))
        transport.drain(FakeLink(self.peer_dst))
        self.assertEqual(len(self.spool.jobs("tx")), 1)
        self.assertEqual(self.spool.jobs("custody"), [])


class CustodyLoopTests(unittest.TestCase):
    """The full sender→receiver loop: custody move, CCS emission, and
    sender-side reconciliation through the real dispatcher pipeline."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.sender_spool = Spool(os.path.join(self._tmp.name, "sender"))
        self.receiver_spool = Spool(os.path.join(self._tmp.name, "receiver"))
        self.now = 1795680000
        owner_identity, owner_hash = make_owner()
        self.policy = SharePolicy(
            owner_hash, salt=SALT, owner_public_key=owner_identity.sig_pub_bytes
        )

    def receive_and_dispatch(self, spool, envelope, sender_hash=None, sender_destination_hash=None, handlers=None):
        spool.receive(envelope.serialize())
        dispatcher = _LocalDispatcher(spool, self.policy, handlers or {}, now=self.now)
        return dispatcher.process_rx(
            bearer="-",
            sender_hash=sender_hash,
            sender_destination_hash=sender_destination_hash,
        )

    def test_ccs_reconciliation_clears_custody(self):
        sender_identity = identity_hex()
        peer_transport_hash = peer_hex(4)
        # the sender holds a custody job toward the peer
        job = Envelope(
            {
                "v": "1",
                "id": "019a4f12",
                "grade": "G",
                "src": sender_identity,
                "dst": peer_transport_hash,
                "created": "1795679520",
                "ttl": "3628800",
                "cmd": "sync-delta",
                "cap": "none",
            },
            b"payload",
        )
        self.sender_spool.enqueue(job)
        self.sender_spool.to_custody(job)

        # the receiver processes the job (handler fails → rejected CCS)
        received = Envelope(
            {
                "v": "1",
                "id": "019a4f12",
                "grade": "G",
                "src": sender_identity,
                "dst": "8f3a1c9b2e4d7011aabbccddeeff0011",
                "created": "1795679520",
                "ttl": "3628800",
                "cmd": "sync-delta",
                "args": "share=notes",
                "flags": "custody",
                "cap": "none",
            },
            b"payload",
        )
        receipts = self.receive_and_dispatch(
            self.receiver_spool,
            received,
            sender_hash=bytes.fromhex(peer_hex()),
            sender_destination_hash=bytes.fromhex(peer_transport_hash),
            handlers={"sync-delta": lambda env, args, ctx=None: None},
        )
        # emit the CCS exactly like the transport does
        emit_acknowledgements(
            self.receiver_spool, receipts, peer_hex(), now=self.now
        )
        ccs = [envelope for envelope, _ in self.receiver_spool.jobs("tx")][0]
        self.assertEqual(ccs.cmd, "rrcp-ccs")
        self.assertEqual(ccs.payload, b"rejected=019a4f12:cap-denied\n")

        # the sender processes the CCS with the real daemon handler
        sender_handlers = build_handlers({}, self.sender_spool, bytes.fromhex(sender_identity), now=self.now)
        sender_receipts = self.receive_and_dispatch(
            self.sender_spool,
            ccs,
            sender_hash=bytes.fromhex(peer_hex()),
            sender_destination_hash=bytes.fromhex(peer_transport_hash),
            handlers=sender_handlers,
        )
        self.assertEqual([item.status for item in sender_receipts], ["delivered"])
        # custody cleared, nothing left queued
        self.assertEqual(self.sender_spool.jobs("custody"), [])
        self.assertEqual(self.sender_spool.jobs("tx"), [])

    def test_ccs_from_stranger_does_not_clear_custody(self):
        sender_identity = identity_hex()
        peer_transport_hash = peer_hex(4)
        job = Envelope(
            {
                "v": "1",
                "id": "019a4f12",
                "grade": "G",
                "src": sender_identity,
                "dst": peer_transport_hash,
                "created": "1795679520",
                "ttl": "3628800",
                "cmd": "sync-delta",
                "cap": "none",
            },
            b"payload",
        )
        self.sender_spool.enqueue(job)
        self.sender_spool.to_custody(job)

        # a third party's link delivers a CCS claiming acceptance
        stranger_ccs = build_record(
            "rrcp-ccs",
            bytes.fromhex(peer_hex(9)),
            bytes.fromhex(sender_identity),
            b"accepted=019a4f12\n",
            1795679600,
            RECORD_TTL,
        )
        handlers = build_handlers({}, self.sender_spool, bytes.fromhex(sender_identity), now=self.now)
        self.receive_and_dispatch(
            self.sender_spool,
            stranger_ccs,
            sender_hash=bytes.fromhex(peer_hex(9)),
            sender_destination_hash=bytes.fromhex(peer_hex(9)),
            handlers=handlers,
        )
        # the custody job toward the real peer survives
        self.assertEqual([item.id for item, _ in self.sender_spool.jobs("custody")], ["019a4f12"])

    def test_ccs_with_mismatched_src_ignored(self):
        # the link attests peer A, but the record claims peer B minted it
        sender_identity = identity_hex()
        job = Envelope(
            {
                "v": "1",
                "id": "019a4f12",
                "grade": "G",
                "src": sender_identity,
                "dst": peer_hex(4),
                "created": "1795679520",
                "ttl": "3628800",
                "cmd": "sync-delta",
                "cap": "none",
            },
            b"payload",
        )
        self.sender_spool.enqueue(job)
        self.sender_spool.to_custody(job)
        forged = Envelope(
            {
                "v": "1",
                "id": "aaaa0001",
                "grade": "0",
                "src": peer_hex(7),  # claims a different origin
                "dst": sender_identity,
                "created": "1795679600",
                "ttl": str(RECORD_TTL),
                "cmd": "rrcp-ccs",
                "cap": "none",
            },
            b"accepted=019a4f12\n",
        )
        handlers = build_handlers({}, self.sender_spool, bytes.fromhex(sender_identity), now=self.now)
        self.receive_and_dispatch(
            self.sender_spool,
            forged,
            sender_hash=bytes.fromhex(peer_hex(4)),
            sender_destination_hash=bytes.fromhex(peer_hex(4)),
            handlers=handlers,
        )
        self.assertEqual([item.id for item, _ in self.sender_spool.jobs("custody")], ["019a4f12"])


class _LocalDispatcher:
    """Minimal dispatcher shim standing in for rrcp.Dispatcher in loop
    tests; the real dispatcher's process_rx signature is mirrored."""

    def __init__(self, spool, policy, handlers, now):
        from rrcp.dispatcher import Dispatcher

        self._inner = Dispatcher(spool, policy, handlers, now=now)

    def process_rx(self, bearer="-", sender_hash=None, sender_destination_hash=None):
        return self._inner.process_rx(
            bearer=bearer,
            sender_hash=sender_hash,
            sender_destination_hash=sender_destination_hash,
        )


if __name__ == "__main__":
    unittest.main()
