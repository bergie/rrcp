import os
import tempfile
import unittest

from rrcp import Envelope, EnvelopeError, Spool, SpoolError, parse
from tests.test_envelope import make_fields


def make_envelope(**overrides):
    return Envelope(make_fields(**overrides))


class SpoolDirectoryTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.spool = Spool(os.path.join(self._tmp.name, "spool"))

    def test_init_creates_spec_directories(self):
        for name in ("tmp", "tx", "custody", "rx", "seen", "state"):
            self.assertTrue(
                os.path.isdir(os.path.join(self.spool.root, name)),
                f"missing spool directory: {name}",
            )

    def test_enqueue_writes_filename_convention(self):
        path = self.spool.enqueue(make_envelope())
        self.assertEqual(os.path.dirname(path), os.path.join(self.spool.root, "tx"))
        self.assertEqual(os.path.basename(path), make_envelope().filename)
        with open(path, "rb") as handle:
            self.assertEqual(parse(handle.read()).id, "019a4f12")
        self.assertEqual(os.listdir(os.path.join(self.spool.root, "tmp")), [])

    def test_enqueue_rejects_duplicate_filename(self):
        self.spool.enqueue(make_envelope())
        with self.assertRaises(SpoolError):
            self.spool.enqueue(make_envelope())

    def test_jobs_sort_priority_then_fifo(self):
        bulk = make_envelope(grade="W", id="00000002", created="1795679000")
        flash = make_envelope(grade="0", id="00000003", created="1795679500")
        first = make_envelope(grade="G", id="00000001", created="1795679100")
        second = make_envelope(grade="G", id="00000004", created="1795679400")
        for envelope in (bulk, flash, second, first):
            self.spool.enqueue(envelope)
        ids = [envelope.id for envelope, _ in self.spool.jobs()]
        self.assertEqual(ids, ["00000003", "00000001", "00000004", "00000002"])


class SpoolExpiryTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.spool = Spool(os.path.join(self._tmp.name, "spool"))

    def test_purge_expired_removes_and_returns_jobs(self):
        expired = make_envelope(id="0000000a", ttl="10")
        alive = make_envelope(id="0000000b", ttl="3628800")
        self.spool.enqueue(expired)
        self.spool.enqueue(alive)
        removed = self.spool.purge_expired(expired.created + 11)
        self.assertEqual([envelope.id for envelope in removed], [expired.id])
        self.assertEqual([envelope.id for envelope, _ in self.spool.jobs()], [alive.id])
        self.assertFalse(os.path.exists(os.path.join(self.spool.root, "tx", expired.filename)))

    def test_purge_keeps_jobs_exactly_at_ttl_boundary(self):
        envelope = make_envelope(ttl="10")
        self.spool.enqueue(envelope)
        self.spool.purge_expired(envelope.created + 10)
        self.assertEqual(len(self.spool.jobs()), 1)


class SpoolCustodyTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.spool = Spool(os.path.join(self._tmp.name, "spool"))

    def test_to_custody_moves_out_of_tx(self):
        envelope = make_envelope(flags="custody")
        self.spool.enqueue(envelope)
        path = self.spool.to_custody(envelope)
        self.assertEqual(os.path.dirname(path), os.path.join(self.spool.root, "custody"))
        self.assertEqual(self.spool.jobs("tx"), [])
        self.assertEqual([parsed.id for parsed, _ in self.spool.jobs("custody")], [envelope.id])

    def test_to_custody_requires_queued_job(self):
        with self.assertRaises(SpoolError):
            self.spool.to_custody(make_envelope())

    def test_retry_copies_back_keeping_custody_copy(self):
        envelope = make_envelope(flags="custody")
        self.spool.enqueue(envelope)
        self.spool.to_custody(envelope)
        path = self.spool.retry_from_custody(envelope)
        self.assertEqual(os.path.dirname(path), os.path.join(self.spool.root, "tx"))
        self.assertEqual(len(self.spool.jobs("custody")), 1)
        self.assertEqual([parsed.id for parsed, _ in self.spool.jobs()], [envelope.id])

    def test_retry_is_noop_when_already_queued(self):
        envelope = make_envelope(flags="custody")
        self.spool.enqueue(envelope)
        self.spool.to_custody(envelope)
        first = self.spool.retry_from_custody(envelope)
        second = self.spool.retry_from_custody(envelope)
        self.assertEqual(first, second)
        self.assertEqual(len(self.spool.jobs()), 1)


class SpoolSeenTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.spool = Spool(os.path.join(self._tmp.name, "spool"))

    def test_seen_markers_are_zero_byte_files(self):
        digest = "a" * 64
        self.assertFalse(self.spool.has_seen(digest))
        path = self.spool.mark_seen(digest)
        self.assertTrue(self.spool.has_seen(digest))
        self.assertEqual(os.path.getsize(path), 0)

    def test_alternative_src_id_marker_accepted(self):
        marker = "4d12e890aabbccdd1122334455667788-019a4f12"
        self.spool.mark_seen(marker)
        self.assertTrue(self.spool.has_seen(marker))

    def test_malformed_markers_rejected(self):
        for marker in ("", "zz", "a" * 63, "../escape"):
            with self.assertRaises(SpoolError):
                self.spool.mark_seen(marker)

    def test_prune_seen_removes_only_stale_markers(self):
        import time as time_module

        old_marker = "b" * 64
        fresh_marker = "c" * 64
        old_path = self.spool.mark_seen(old_marker)
        self.spool.mark_seen(fresh_marker)
        # backdate the old marker past the horizon
        stale = time_module.time() - 3628801
        os.utime(old_path, (stale, stale))
        removed = self.spool.prune_seen(time_module.time())
        self.assertEqual(removed, [old_marker])
        self.assertFalse(self.spool.has_seen(old_marker))
        self.assertTrue(self.spool.has_seen(fresh_marker))


class SpoolIngestBoundTests(unittest.TestCase):
    """§8 resource bounds: hostile oversized envelopes are refused."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.spool = Spool(os.path.join(self._tmp.name, "spool"))

    def test_receive_refuses_oversized_envelopes(self):
        # simulate a giant payload without allocating it: shrink the
        # bound for the test via the spool module's imported constant
        import rrcp.spool as spool_module

        envelope = make_envelope()
        wire = envelope.serialize()
        original = spool_module.MAX_ENVELOPE_BYTES
        spool_module.MAX_ENVELOPE_BYTES = len(wire) - 1
        try:
            with self.assertRaises(EnvelopeError):
                self.spool.receive(wire + b"x")
            self.assertEqual(os.listdir(os.path.join(self.spool.root, "rx")), [])
        finally:
            spool_module.MAX_ENVELOPE_BYTES = original

    def test_receive_accepts_envelopes_at_the_bound(self):
        envelope = Envelope(make_fields(), payload=b"x" * 64)
        received = self.spool.receive(envelope.serialize())
        self.assertEqual(received.id, envelope.id)


if __name__ == "__main__":
    unittest.main()
