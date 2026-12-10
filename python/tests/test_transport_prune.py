"""Unit tests for ``Transport.prune_dead_links`` (daemon dead-link pruning).

After a shared-instance restart established links can stay in
``transport.links`` without the closed callback ever firing; the daemon
must prune non-ACTIVE links each cycle or it drains a corpse forever and
never re-dials. Uses real ``RNS.Link`` status constants against fake link
objects, so no live RNS stack is needed.
"""

import unittest

import RNS

from rrcp.transport import Transport


class FakeLink:
    def __init__(self, status):
        self.status = status


def bare_transport(*links):
    transport = Transport.__new__(Transport)
    transport.links = list(links)
    return transport


class PruneDeadLinksTests(unittest.TestCase):
    def test_keeps_active_drops_closed_and_stale(self):
        active = FakeLink(RNS.Link.ACTIVE)
        stale = FakeLink(RNS.Link.STALE)
        closed = FakeLink(RNS.Link.CLOSED)
        transport = bare_transport(active, stale, closed)
        self.assertEqual(transport.prune_dead_links(), [active])
        self.assertEqual(transport.links, [active])

    def test_all_dead_empties_the_list(self):
        transport = bare_transport(
            FakeLink(RNS.Link.STALE), FakeLink(RNS.Link.CLOSED)
        )
        self.assertEqual(transport.prune_dead_links(), [])

    def test_no_links_is_a_no_op(self):
        transport = bare_transport()
        self.assertEqual(transport.prune_dead_links(), [])

    def test_only_established_shapes_are_handled(self):
        # links enter self.links only after establishment (ACTIVE), so
        # PENDING/HANDSHAKE must never appear — but if one ever did, the
        # prune must drop it too rather than drain a half-open link
        transport = bare_transport(FakeLink(RNS.Link.PENDING))
        self.assertEqual(transport.prune_dead_links(), [])


if __name__ == "__main__":
    unittest.main()
