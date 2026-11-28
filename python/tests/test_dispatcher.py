import hashlib
import os
import tempfile
import unittest

from rrcp import (
    AuthorizationError,
    Dispatcher,
    Envelope,
    RELATION_WRITE,
    ShareAuthority,
    SharePolicy,
    Spool,
    parse_args,
)
from rrcp.dispatcher import ArgumentError

SALT = bytes(range(32))


def peer_hex(seed=3):
    return bytes(range(seed, seed + 16)).hex()


class DispatcherTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.spool = Spool(os.path.join(self._tmp.name, "spool"))
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import hashes

        self.owner_key = Ed25519PrivateKey.from_private_bytes(bytes(range(200, 232)))
        digest = hashes.Hash(hashes.SHA256())
        digest.update(self.owner_key.public_key().public_bytes_raw())
        owner_hash = digest.finalize()[:16]
        self.peer = peer_hex()
        self.authority = ShareAuthority("notes", self.owner_key, owner_hash, salt=SALT)
        self.policy = SharePolicy(
            owner_hash, salt=SALT, owner_public_key=self.owner_key.public_key().public_bytes_raw()
        )
        self.handled = []
        self.handlers = {"sync-delta": lambda env, args, ctx=None: self.handled.append((env, args))}
        self.now = 1795680000
        self.dispatcher = Dispatcher(self.spool, self.policy, self.handlers, now=self.now)

    def make_envelope(self, **overrides):
        fields = {
            "v": "1",
            "id": "019a4f12",
            "grade": "G",
            "src": self.peer,
            "dst": "8f3a1c9b2e4d7011aabbccddeeff0011",
            "created": "1795679520",
            "ttl": "3628800",
            "cmd": "sync-delta",
            "args": "share=notes",
            "cap": self.authority.mint(RELATION_WRITE, bytes.fromhex(self.peer)),
        }
        fields.update(overrides)
        payload = overrides.pop("_payload", b"delta-bytes")
        return Envelope(fields, payload)

    def receive(self, envelope):
        return self.spool.receive(envelope.serialize())

    def test_delivered_runs_handler_and_commits(self):
        envelope = self.receive(self.make_envelope())
        receipts = self.dispatcher.process_rx(sender_hash=bytes.fromhex(self.peer))
        self.assertEqual(receipts[0].status, "delivered")
        self.assertEqual(len(self.handled), 1)
        self.assertEqual(self.handled[0][1], {"share": "notes"})
        # replay marker committed: full-envelope digest form
        marker = __import__("hashlib").sha256(envelope.serialize()).hexdigest()
        self.assertTrue(self.spool.has_seen(marker))
        self.assertEqual(self.spool.jobs("rx"), [])

    def test_duplicate_replayed_job_dropped(self):
        # a byte-identical retransmission (same id, same created) is a
        # replay: the full-envelope marker matches and the job is dropped
        wire = self.make_envelope().serialize()
        self.spool.receive(wire)
        self.dispatcher.process_rx(sender_hash=bytes.fromhex(self.peer))
        self.spool.receive(wire)
        receipts = self.dispatcher.process_rx(sender_hash=bytes.fromhex(self.peer))
        self.assertEqual(receipts[0].status, "duplicate")
        self.assertEqual(len(self.handled), 1)
        self.assertEqual(self.spool.jobs("rx"), [])

    def test_new_job_with_identical_payload_is_reprocessed(self):
        # a genuinely new transmission (fresh id) carrying an identical
        # payload is processed again — handlers are idempotent, and this is
        # what keeps periodic sync-manifests re-evaluating
        cap = self.authority.mint(RELATION_WRITE, bytes.fromhex(self.peer))
        self.receive(self.make_envelope(cap=cap))
        self.dispatcher.process_rx(sender_hash=bytes.fromhex(self.peer))
        self.receive(self.make_envelope(id="019a4f13", cap=cap))
        receipts = self.dispatcher.process_rx(sender_hash=bytes.fromhex(self.peer))
        self.assertEqual(receipts[0].status, "delivered")
        self.assertEqual(len(self.handled), 2)

    def test_expired_job_deleted(self):
        envelope = self.receive(
            self.make_envelope(created="1795000000", ttl="10", flags="report-del")
        )
        receipts = self.dispatcher.process_rx(sender_hash=bytes.fromhex(self.peer))
        self.assertEqual(receipts[0].status, "expired")
        self.assertTrue(receipts[0].report_deletion)
        self.assertEqual(self.handled, [])
        self.assertEqual(self.spool.jobs("rx"), [])

    def test_garbage_cap_rejected_as_cap_denied(self):
        # a spec-compliant carrier never delivers a cap-less envelope (§3.1
        # requires cap), but a lenient sneakernet drop can: it parses, the
        # token does not
        envelope = self.receive(self.make_envelope(cap="aGVsbG8="))
        receipts = self.dispatcher.process_rx(sender_hash=bytes.fromhex(self.peer))
        self.assertEqual(receipts[0].status, "rejected")
        self.assertEqual(receipts[0].reason, "cap-denied")
        self.assertEqual(self.handled, [])

    def test_malformed_envelope_removed_and_reported(self):
        # junk dropped straight into rx/ (sneakernet §4.3) is consumed
        with open(os.path.join(self.spool.root, "rx", "garbage-00000000.rrcp"), "wb") as handle:
            handle.write(b"not an envelope at all\n\n")
        receipts = self.dispatcher.process_rx(sender_hash=bytes.fromhex(self.peer))
        self.assertEqual(receipts[0].status, "rejected")
        self.assertEqual(receipts[0].reason, "malformed-envelope")
        self.assertEqual(os.listdir(os.path.join(self.spool.root, "rx")), [])
        with open(os.path.join(self.spool.root, "state", "xferlog")) as handle:
            self.assertIn("rejected:malformed-envelope", handle.read())

    def test_ungranted_peer_rejected_as_cap_denied(self):
        # the token grants a different peer than the envelope's src claims
        stranger = peer_hex(9)
        envelope = self.receive(
            self.make_envelope(cap=self.authority.mint(RELATION_WRITE, bytes.fromhex(stranger)))
        )
        receipts = self.dispatcher.process_rx(sender_hash=bytes.fromhex(self.peer))
        self.assertEqual(receipts[0].reason, "cap-denied")

    def test_unattested_link_sender_rejected(self):
        # over a link-based bearer the sender must be attested by the
        # convergence layer; a job whose src merely claims an authorized
        # identity must never authorize (caps are bearer tokens)
        envelope = self.receive(self.make_envelope())
        receipts = self.dispatcher.process_rx(bearer="tcp")
        self.assertEqual(receipts[0].status, "rejected")
        self.assertEqual(receipts[0].reason, "unauthenticated-sender")
        self.assertEqual(self.handled, [])
        # failed jobs are not committed: retry after proper attestation works
        self.assertFalse(
            self.spool.has_seen(hashlib.sha256(envelope.serialize()).hexdigest())
        )

    def test_sneakernet_falls_back_to_src(self):
        # physical-media bearers vouch for delivery integrity, so the
        # envelope's src is an acceptable authorization identity there
        envelope = self.receive(self.make_envelope())
        receipts = self.dispatcher.process_rx(bearer="sneakernet")
        self.assertEqual(receipts[0].status, "delivered")
        self.assertEqual(len(self.handled), 1)
        self.assertTrue(
            self.spool.has_seen(hashlib.sha256(envelope.serialize()).hexdigest())
        )

    def test_read_relation_not_valid_for_write_command(self):
        envelope = self.receive(
            self.make_envelope(cap=self.authority.mint("read", bytes.fromhex(self.peer)))
        )
        receipts = self.dispatcher.process_rx(sender_hash=bytes.fromhex(self.peer))
        self.assertEqual(receipts[0].reason, "cap-denied")

    def test_unknown_command_rejected(self):
        # a command name outside the token charset is malformed outright
        envelope = self.receive(self.make_envelope(cmd="rmdir", args=""))
        receipts = self.dispatcher.process_rx(sender_hash=bytes.fromhex(self.peer))
        self.assertEqual(receipts[0].status, "rejected")
        self.assertEqual(receipts[0].reason, "unknown-cmd")

    def test_share_scoped_command_without_share_rejected(self):
        envelope = self.receive(self.make_envelope(args=""))
        receipts = self.dispatcher.process_rx(sender_hash=bytes.fromhex(self.peer))
        self.assertEqual(receipts[0].reason, "malformed-args")

    def test_malformed_args_rejected(self):
        envelope = self.receive(self.make_envelope(args="share=notes broken"))
        receipts = self.dispatcher.process_rx(sender_hash=bytes.fromhex(self.peer))
        self.assertEqual(receipts[0].reason, "malformed-args")

    def test_handler_error_contained(self):
        def boom(envelope, args, ctx=None):
            raise RuntimeError("boom")

        self.dispatcher.handlers["sync-delta"] = boom
        self.receive(self.make_envelope())
        receipts = self.dispatcher.process_rx(sender_hash=bytes.fromhex(self.peer))
        self.assertEqual(receipts[0].reason, "handler-error")
        # failed jobs are not committed as seen: retry is possible
        self.assertEqual(self.spool.jobs("rx"), [])
        self.assertFalse(self.spool.has_seen(self.make_envelope().sha256()))

    def test_non_share_command_skips_authorization(self):
        calls = []
        self.dispatcher.handlers["rrcp-ccs"] = lambda env, args, ctx=None: calls.append(env)
        # envelope must carry a syntactically present cap (§3.1 requires it)
        # but non-share commands never decode or evaluate it
        envelope = self.receive(self.make_envelope(cmd="rrcp-ccs", args="", cap="aGVsbG8="))
        receipts = self.dispatcher.process_rx(sender_hash=bytes.fromhex(self.peer))
        self.assertEqual(receipts[0].status, "delivered")
        self.assertEqual(len(calls), 1)

    def test_xferlog_accounting_line(self):
        self.receive(self.make_envelope())
        self.dispatcher.process_rx(sender_hash=bytes.fromhex(self.peer))
        with open(os.path.join(self.spool.root, "state", "xferlog")) as handle:
            lines = handle.read().strip().split("\n")
        self.assertEqual(len(lines), 1)
        fields = lines[0].split(" ")
        self.assertEqual(len(fields), 8)
        timestamp, peer, size, duration, bearer, grade, cmd, status = fields
        self.assertEqual(timestamp, str(self.now))
        self.assertEqual(peer, self.peer)
        self.assertGreater(int(size), 0)
        self.assertEqual(bearer, "-")
        self.assertEqual(grade, "G")
        self.assertEqual(cmd, "sync-delta")
        self.assertEqual(status, "delivered")

    def test_rejected_jobs_log_reason_in_status(self):
        self.receive(self.make_envelope(cap="aGVsbG8="))
        self.dispatcher.process_rx(sender_hash=bytes.fromhex(self.peer))
        with open(os.path.join(self.spool.root, "state", "xferlog")) as handle:
            self.assertTrue(handle.read().strip().endswith("rejected:cap-denied"))

    def test_oversized_rx_file_consumed_without_reading(self):
        # files can land in rx/ past the ingest bound only via a lenient
        # sneakernet drop; they are consumed un-read rather than loaded
        import rrcp.dispatcher as dispatcher_module

        original = dispatcher_module.MAX_ENVELOPE_BYTES
        dispatcher_module.MAX_ENVELOPE_BYTES = 8
        try:
            with open(os.path.join(self.spool.root, "rx", "big-00000000.rrcp"), "wb") as handle:
                handle.write(b"x" * 32)
            receipts = self.dispatcher.process_rx(sender_hash=bytes.fromhex(self.peer))
            self.assertEqual(receipts[0].status, "rejected")
            self.assertEqual(receipts[0].reason, "oversized-envelope")
            self.assertEqual(self.spool.jobs("rx"), [])
        finally:
            dispatcher_module.MAX_ENVELOPE_BYTES = original

    def test_bearer_recorded(self):
        self.receive(self.make_envelope())
        self.dispatcher.process_rx(sender_hash=bytes.fromhex(self.peer), bearer="tcp")
        with open(os.path.join(self.spool.root, "state", "xferlog")) as handle:
            self.assertIn(" tcp ", handle.read())

    def test_concurrent_process_rx_runs_are_serialized(self):
        # RNS callbacks run on their own threads; two simultaneous
        # process_rx calls (e.g. exec request + resource conclusion) must
        # not race over the same rx/ files — with the lock, exactly one
        # run sees the pending job and the other sees an empty rx/
        import threading

        self.receive(self.make_envelope())
        results = []

        def run():
            results.append(
                self.dispatcher.process_rx(sender_hash=bytes.fromhex(self.peer))
            )

        threads = [threading.Thread(target=run) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(sum(len(receipts) for receipts in results), 1)
        self.assertEqual(len(self.handled), 1)


class ParseArgsTests(unittest.TestCase):
    def test_parse_and_reject(self):
        self.assertEqual(parse_args("share=notes base_seq=41"), {"share": "notes", "base_seq": "41"})
        self.assertEqual(parse_args(""), {})
        with self.assertRaises(ArgumentError):
            parse_args("nobreak")
        with self.assertRaises(ArgumentError):
            parse_args("a=1 a=2")


if __name__ == "__main__":
    unittest.main()
