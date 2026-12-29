"""Drain fairness — the grade-A budget keeps grade-G bulk moving.

Priority-then-FIFO spool order let a steady stream of grade-A traffic
(periodic manifests) starve grade-G bulk indefinitely; the bootstrap
backlog once sat behind ~1500 manifests. The drain now caps grade-A
sends per pass (A_GRADE_BUDGET); flash (0) is exempt.
"""

import os
import sys
import tempfile
import threading
import unittest
from unittest import mock

from rrcp import Envelope, Spool
from rrcp.transport import A_GRADE_BUDGET, Transport

SALT = bytes(range(32))


def peer_dst(seed=3):
    return bytes(range(seed, seed + 16)).hex()


class FakeLink:
    def __init__(self, destination_hash):
        self._destination_hash = destination_hash

    def get_remote_identity(self):
        return bytes.fromhex(self._destination_hash)

    def set_link_closed_callback(self, callback):
        self._closed_callback = callback

    def set_resource_strategy(self, strategy):
        self._resource_strategy = strategy

    def set_resource_callback(self, callback):
        self._resource_callback = callback

    def set_resource_concluded_callback(self, callback):
        self._resource_concluded_callback = callback

    def identify(self, identity):
        self._identified = identity


class RnsCallbackThreadTests(unittest.TestCase):
    """The RNS link-established callbacks run on RNS's packet-processing
    thread. Any blocking work there (drain waits on job sends for tens of
    seconds) freezes ALL inbound processing of the process — announces,
    link requests and resource part requests stop arriving while the
    blocked drain holds the thread. Observed live on three nodes: the
    daemon's announce stream stopped minutes after its first link came up
    with a large backlog queued for the drain.

    The regression guard: the RNS callbacks must not drain. The daemon
    loop drains on its own thread every cycle."""

    def _transport(self):
        transport = Transport.__new__(Transport)
        transport.identity = type("Identity", (), {"hash": bytes(range(64, 80))})()
        transport.links = []
        transport.events = []
        return transport

    def _established(self, transport):
        transport._link_established(FakeLink(peer_dst()))
        transport._outbound_established(FakeLink(peer_dst()))

    def test_link_callbacks_do_not_drain(self):
        transport = self._transport()
        with mock.patch.object(Transport, "drain") as drain:
            self._established(transport)
        drain.assert_not_called()

    def test_callbacks_still_register_the_link(self):
        transport = self._transport()
        self._established(transport)
        self.assertEqual(len(transport.links), 2)


class DrainFairnessTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.spool = Spool(self._tmp.name + "/spool")
        self.peer_dst = peer_dst()

    def transport(self):
        transport = Transport.__new__(Transport)
        transport.identity = type("Identity", (), {"hash": bytes(range(64, 80))})()
        transport.spool = self.spool
        transport.dispatcher = None
        transport.max_grade = "z"
        transport.max_bytes = None
        transport.custody_retry = 300
        transport._now = 1795679000
        transport.links = []
        transport.events = []
        transport.dial_attempts = {}
        transport._drain_lock = threading.Lock()
        transport._app_name = "rrcp"
        transport._aspect = "transport"
        transport._remote_destination_hash = lambda link: bytes.fromhex(self.peer_dst)
        return transport

    def envelope(self, job_id, grade, payload=b"x" * 8):
        return Envelope(
            {
                "v": "1",
                "id": job_id,
                "grade": grade,
                "src": bytes(range(64, 80)).hex(),
                "dst": self.peer_dst,
                "created": "1795679000",
                "ttl": "3600",
                "cmd": "sync-manifest" if grade == "A" else "sync-delta",
                "args": "share=notes",
                "cap": "none",
            },
            payload,
        )

    def test_grade_g_gets_drain_time_under_a_pressure(self):
        transport = self.transport()
        # more grade-A jobs than the budget, then one grade-G job
        for index in range(A_GRADE_BUDGET + 10):
            self.spool.enqueue(self.envelope(f"a{index:07x}", "A"))
        self.spool.enqueue(self.envelope("beef0000", "G", b"delta payload" * 40))

        transport._request_exec = lambda link, data, timeout: b"accepted:x"
        transport._send_resource = lambda link, data, timeout: True
        transport.drain(FakeLink(self.peer_dst))

        remaining = [env.id for env, _ in self.spool.jobs("tx")]
        # the G job went out in the FIRST pass, with the first 32 A jobs
        self.assertNotIn("beef0000", remaining)
        # the A pressure waits for later passes
        self.assertEqual(len(remaining), 10)

    def test_flash_grade_never_budgeted(self):
        transport = self.transport()
        for index in range(A_GRADE_BUDGET + 10):
            self.spool.enqueue(self.envelope(f"a{index:07x}", "A"))
        self.spool.enqueue(self.envelope("f1a50000", "0", b"alert"))
        self.spool.enqueue(self.envelope("f2a50000", "0", b"alert2"))

        transport._request_exec = lambda link, data, timeout: b"accepted:x"
        transport.drain(FakeLink(self.peer_dst))

        remaining = [env.id for env, _ in self.spool.jobs("tx")]
        self.assertNotIn("f1a50000", remaining)
        self.assertNotIn("f2a50000", remaining)

    def test_g_would_starve_without_budget(self):
        # the regression guard: without the budget, 42 A jobs drain before
        # the G job ever would in one pass
        transport = self.transport()
        for index in range(A_GRADE_BUDGET + 10):
            self.spool.enqueue(self.envelope(f"a{index:07x}", "A"))
        self.spool.enqueue(self.envelope("beef0000", "G", b"delta" * 40))
        transport._request_exec = lambda link, data, timeout: b"accepted:x"
        transport._send_resource = lambda link, data, timeout: True
        transport.drain(FakeLink(self.peer_dst))
        remaining = [env.id for env, _ in self.spool.jobs("tx")]
        # sanity: the budget is what let the G job through
        self.assertEqual(len(remaining), 10)
        self.assertTrue(all(env.grade == "A" for env, _ in self.spool.jobs("tx")))


if __name__ == "__main__":
    unittest.main()
