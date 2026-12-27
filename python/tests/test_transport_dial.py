"""Unit tests for the per-peer dial gating (``Transport.has_link_to``
and ``Transport.recently_dialled``).

A multi-peer node dials each mounted share's peer independently: "some
link exists" must not suppress dials to the others, and a pending dial
(within the retry window) needs no re-dial spam — RNS times link
requests out on its own. Uses real RNS destination-hash derivation
against fake links and identity hashes, so no live RNS stack is needed.
"""

import unittest
from unittest import mock

import RNS

from rrcp.transport import Transport

# fake 16-byte identity hashes (RNS truncated-hash length); the static
# destination-hash derivation accepts raw bytes of this length
PEER_A_IDENTITY = bytes.fromhex("aa" * 16)
PEER_B_IDENTITY = bytes.fromhex("bb" * 16)
PEER_A_DEST = RNS.Destination.hash(PEER_A_IDENTITY, "rrcp", "transport")
PEER_B_DEST = RNS.Destination.hash(PEER_B_IDENTITY, "rrcp", "transport")


class FakeLink:
    """get_remote_identity() returns the raw identity hash, which the
    real ``Destination.hash_from_name_and_identity`` accepts."""

    def __init__(self, identity_hash):
        self._identity_hash = identity_hash

    def get_remote_identity(self):
        return self._identity_hash


def bare_transport(links=(), dial_attempts=None):
    transport = Transport.__new__(Transport)
    transport.links = list(links)
    transport.dial_attempts = dict(dial_attempts or {})
    transport.path_requests = {}
    return transport


class HasLinkToTests(unittest.TestCase):
    def test_true_for_the_linked_peer(self):
        transport = bare_transport([FakeLink(PEER_A_IDENTITY)])
        self.assertTrue(transport.has_link_to(PEER_A_DEST))

    def test_false_for_another_peer(self):
        transport = bare_transport([FakeLink(PEER_A_IDENTITY)])
        self.assertFalse(transport.has_link_to(PEER_B_DEST))

    def test_false_without_links(self):
        transport = bare_transport()
        self.assertFalse(transport.has_link_to(PEER_A_DEST))

    def test_matches_the_right_peer_among_several(self):
        transport = bare_transport([FakeLink(PEER_A_IDENTITY), FakeLink(PEER_B_IDENTITY)])
        self.assertTrue(transport.has_link_to(PEER_A_DEST))
        self.assertTrue(transport.has_link_to(PEER_B_DEST))

    def test_unidentified_link_matches_nothing(self):
        class AnonymousLink:
            def get_remote_identity(self):
                return None

        transport = bare_transport([AnonymousLink()])
        self.assertFalse(transport.has_link_to(PEER_A_DEST))


class RecentlyDialledTests(unittest.TestCase):
    def test_false_when_never_dialled(self):
        transport = bare_transport()
        self.assertFalse(transport.recently_dialled(PEER_A_DEST))

    def test_true_within_the_window(self):
        import time

        transport = bare_transport(dial_attempts={PEER_A_DEST: time.monotonic()})
        self.assertTrue(transport.recently_dialled(PEER_A_DEST))

    def test_false_beyond_the_window(self):
        import time

        transport = bare_transport(
            dial_attempts={PEER_A_DEST: time.monotonic() - 61.0}
        )
        self.assertFalse(transport.recently_dialled(PEER_A_DEST))

    def test_custom_window(self):
        import time

        transport = bare_transport(dial_attempts={PEER_A_DEST: time.monotonic() - 2.0})
        self.assertTrue(transport.recently_dialled(PEER_A_DEST, window=3.0))
        self.assertFalse(transport.recently_dialled(PEER_A_DEST, window=1.0))

    def test_failed_recall_does_not_count_against_the_window(self):
        # a peer that has not announced yet must be retried on the next
        # cycle, not throttled by the pending-dial window
        transport = bare_transport()
        with mock.patch.object(RNS.Identity, "recall", return_value=None), \
             mock.patch.object(RNS.Transport, "request_path"):
            with self.assertRaises(ConnectionError):
                transport.connect(PEER_A_DEST)
        self.assertNotIn(PEER_A_DEST, transport.dial_attempts)
        self.assertFalse(transport.recently_dialled(PEER_A_DEST))


if __name__ == "__main__":
    unittest.main()


class ConnectPathRequestTests(unittest.TestCase):
    """Behind a transport hop, peer announces never propagate to leaf
    clients (boundary-mode uplinks); a recall failure must ask the
    network for a path instead of erroring until an announce that never
    comes. Path requests are proof-of-work stamped on RNS >= 1.6.2, so
    they are throttled to one per peer per window."""

    def setUp(self):
        self.transport = bare_transport()
        self.transport._app_name = "rrcp"
        self.transport._aspect = "transport"

    def test_recall_failure_requests_path(self):
        with mock.patch.object(RNS.Identity, "recall", return_value=None) as recall, \
             mock.patch.object(RNS.Transport, "request_path") as request_path:
            with self.assertRaises(ConnectionError):
                self.transport.connect(PEER_A_DEST)
        recall.assert_called_once_with(PEER_A_DEST)
        request_path.assert_called_once_with(PEER_A_DEST)
        # the path request is throttled, the dial is not: a failed recall
        # records no dial against the retry window
        self.assertNotIn(PEER_A_DEST, self.transport.dial_attempts)
        self.assertIn(PEER_A_DEST, self.transport.path_requests)

    def test_path_request_throttled_within_window(self):
        import time

        with mock.patch.object(RNS.Identity, "recall", return_value=None), \
             mock.patch.object(RNS.Transport, "request_path") as request_path:
            for _ in range(5):
                with self.assertRaises(ConnectionError):
                    self.transport.connect(PEER_A_DEST)
        # five dial cycles, one stamped path request
        request_path.assert_called_once()

    def test_path_request_fires_again_after_the_window(self):
        import time

        self.transport.path_requests[PEER_A_DEST] = time.monotonic() - 61.0
        with mock.patch.object(RNS.Identity, "recall", return_value=None), \
             mock.patch.object(RNS.Transport, "request_path") as request_path:
            with self.assertRaises(ConnectionError):
                self.transport.connect(PEER_A_DEST)
        request_path.assert_called_once()

    def test_dial_happens_within_one_cycle_once_the_path_arrives(self):
        # the throttle lives inside connect() on its own map, so the
        # daemon's cheap recall keeps running every cycle: when the path
        # response lands, the recall succeeds and the dial proceeds
        # immediately — the window delays only the (stamped) path request
        with mock.patch.object(RNS.Identity, "recall", return_value=mock.Mock()), \
             mock.patch.object(RNS.Transport, "has_path", return_value=True), \
             mock.patch.object(RNS.Transport, "request_path") as request_path, \
             mock.patch("RNS.Destination"), \
             mock.patch("RNS.Link"):
            self.transport.connect(PEER_A_DEST)
        request_path.assert_not_called()
        self.assertIn(PEER_A_DEST, self.transport.dial_attempts)

    def test_recalled_identity_with_expired_path_requests_path(self):
        # the identity survives in the announce cache but the path has
        # expired: RNS.Link waits for a known path without ever asking
        # for one, so connect() must request the path and defer the dial
        with mock.patch.object(RNS.Identity, "recall", return_value=mock.Mock()), \
             mock.patch.object(RNS.Transport, "has_path", return_value=False), \
             mock.patch.object(RNS.Transport, "request_path") as request_path, \
             mock.patch("RNS.Destination"), \
             mock.patch("RNS.Link") as link:
            with self.assertRaises(ConnectionError):
                self.transport.connect(PEER_A_DEST)
        request_path.assert_called_once_with(PEER_A_DEST)
        link.assert_not_called()
        self.assertIn(PEER_A_DEST, self.transport.path_requests)
        # no dial recorded: dial_attempts means "a link request is
        # pending" — recording here would make the daemon skip connect
        # for the whole window after the path has already arrived
        self.assertNotIn(PEER_A_DEST, self.transport.dial_attempts)

    def test_expired_path_request_is_throttled(self):
        with mock.patch.object(RNS.Identity, "recall", return_value=mock.Mock()), \
             mock.patch.object(RNS.Transport, "has_path", return_value=False), \
             mock.patch.object(RNS.Transport, "request_path") as request_path:
            for _ in range(5):
                with self.assertRaises(ConnectionError):
                    self.transport.connect(PEER_A_DEST)
        # five dial cycles, one stamped path request
        request_path.assert_called_once()
