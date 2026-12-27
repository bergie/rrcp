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
    comes."""

    def test_recall_failure_requests_path(self):
        transport = bare_transport()
        with mock.patch.object(RNS.Identity, "recall", return_value=None) as recall, \
             mock.patch.object(RNS.Transport, "request_path") as request_path:
            with self.assertRaises(ConnectionError):
                transport.connect(PEER_A_DEST)
        recall.assert_called_once_with(PEER_A_DEST)
        request_path.assert_called_once_with(PEER_A_DEST)
        # a failed recall is not a dial: no throttle recorded
        self.assertNotIn(PEER_A_DEST, transport.dial_attempts)
