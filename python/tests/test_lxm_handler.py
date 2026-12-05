"""The §9 ``cmd=lxm`` dispatcher handler — unseal, title dispatch, merge.

Exercises the full §5 pipeline with the lxm handler allowlisted: Dacar
authorization of the envelope ``cap`` (an ``execute`` grant on
``rrcp:cmd:lxm``), unsealing with the receiving node's RNS identity,
title routing, and verify-on-ingest merging of Dacar deltas into the
receiver's replicated policy state — including LWW revocation arriving
after its grant, batch semantics, and the fail-closed behaviors.
"""

import os
import tempfile
import unittest

import RNS

from rrcp import Envelope, paper
from rrcp.auth import ShareAuthority, SharePolicy, share_object
from rrcp.commands.lxm import ACCEPTED_TITLES, build_lxm_handler, seal_policy_payload
from rrcp.dispatcher import Dispatcher
from rrcp.spool import Spool

SALT = bytes(range(32))
T0 = 1700000000


def _identity():
    identity = RNS.Identity()
    identity.create_keys()
    return identity


def _envelope(fields, payload):
    return Envelope(fields, payload)


class LxmHandlerPipeline(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="rrcp-lxm-")
        self.spool = Spool(os.path.join(self.tmp.name, "spool"))
        # roles: owner mints every grant; sender is the paired companion
        # injecting paper jobs; receiver is this node; grantee is whom the
        # carried deltas authorize
        self.owner = _identity()
        self.sender = _identity()
        self.receiver = _identity()
        self.grantee = _identity()
        self.authority = ShareAuthority("policy", self.owner, salt=SALT)
        self.policy = SharePolicy(
            self.owner.hash, salt=SALT, owner_public_key=self.owner.sig_pub_bytes
        )
        handler = build_lxm_handler(self.policy, self.receiver)
        self.dispatcher = Dispatcher(
            self.spool, self.policy, {"lxm": handler}, now=T0 + 60
        )

    def tearDown(self):
        self.tmp.cleanup()

    def _queue_job(self, tokens, grade="G", cap=None, src=None, payload=None):
        cap = cap if cap is not None else self.authority.mint_command("lxm", self.sender.hash)
        if payload is None:
            payload = seal_policy_payload(
                self.receiver, self.sender, tokens, timestamp=float(T0)
            )
        envelope = _envelope(
            {
                "v": "1",
                "id": "ab12cd34",
                "grade": grade,
                "src": (src or self.sender).hash.hex(),
                "dst": self.receiver.hash.hex(),
                "created": str(T0),
                "ttl": "3628800",
                "cmd": "lxm",
                "cap": cap,
            },
            payload,
        )
        self.spool.receive(envelope.serialize())
        return envelope

    def _drain(self, bearer="sneakernet"):
        return self.dispatcher.process_rx(bearer=bearer)

    def test_grant_delta_merges_into_policy_state(self):
        token = self.authority.mint("write", self.grantee.hash)
        self._queue_job([token])
        receipts = self._drain()
        self.assertEqual([r.status for r in receipts], ["delivered"])
        self.assertTrue(
            self.policy.engine.evaluate(share_object("policy"), "write", self.grantee.hash)
        )

    def test_revocation_after_grant_lww(self):
        grant = self.authority.mint("write", self.grantee.hash)
        self._queue_job([grant])
        self.assertEqual([r.status for r in self._drain()], ["delivered"])
        revoke = self.authority.revoke("write", self.grantee.hash)
        self._queue_job([revoke], grade="0")
        self.assertEqual([r.status for r in self._drain()], ["delivered"])
        self.assertFalse(
            self.policy.engine.evaluate(share_object("policy"), "write", self.grantee.hash)
        )

    def test_without_execute_cap_is_cap_denied(self):
        token = self.authority.mint("write", self.grantee.hash)
        self._queue_job([token], cap="bogus-token")
        receipts = self._drain()
        self.assertEqual([r.status for r in receipts], ["rejected"])
        self.assertEqual(receipts[0].reason, "cap-denied")
        self.assertFalse(
            self.policy.engine.evaluate(share_object("policy"), "write", self.grantee.hash)
        )

    def test_paper_for_another_node_fails_unseal(self):
        token = self.authority.mint("write", self.grantee.hash)
        stranger = _identity()
        payload = seal_policy_payload(stranger, self.sender, [token], timestamp=float(T0))
        self._queue_job([token], payload=payload)
        receipts = self._drain()
        self.assertEqual([r.status for r in receipts], ["rejected"])
        self.assertEqual(receipts[0].reason, "unseal-failed")

    def test_unknown_title_denied(self):
        payload = paper.seal(
            self.receiver, self.sender, "chat/message", b"hi", timestamp=float(T0)
        )
        self._queue_job(["x"], payload=payload)
        receipts = self._drain()
        self.assertEqual([r.status for r in receipts], ["rejected"])
        self.assertEqual(receipts[0].reason, "title-denied")

    def test_batch_applies_valid_elements_individually(self):
        good = self.authority.mint("write", self.grantee.hash)
        # one valid delta plus one that decodes to garbage
        elements = [good, b"\xff\xfe\xfd"]
        payload = seal_policy_payload(
            self.receiver, self.sender, elements, timestamp=float(T0)
        )
        self._queue_job(elements, payload=payload)
        receipts = self._drain()
        self.assertEqual([r.status for r in receipts], ["delivered"])
        self.assertTrue(
            self.policy.engine.evaluate(share_object("policy"), "write", self.grantee.hash)
        )

    def test_batch_of_only_invalid_elements_rejected(self):
        elements = [b"\xff\xfe\xfd", b"\x00\x01\x02\x03\x04\x05"]
        payload = seal_policy_payload(
            self.receiver, self.sender, elements, timestamp=float(T0)
        )
        self._queue_job(elements, payload=payload)
        receipts = self._drain()
        self.assertEqual([r.status for r in receipts], ["rejected"])
        self.assertEqual(receipts[0].reason, "batch-empty")

    def test_link_bearer_requires_attested_sender(self):
        """Over a link bearer an unattested src claim never authorizes (§4.1)."""
        token = self.authority.mint("write", self.grantee.hash)
        self._queue_job([token])
        receipts = self._drain(bearer="rns")
        self.assertEqual([r.status for r in receipts], ["rejected"])
        self.assertEqual(receipts[0].reason, "unauthenticated-sender")

    def test_link_bearer_with_attested_sender_delivers(self):
        token = self.authority.mint("write", self.grantee.hash)
        self._queue_job([token])
        receipts = self.dispatcher.process_rx(
            bearer="rns", sender_hash=self.sender.hash
        )
        self.assertEqual([r.status for r in receipts], ["delivered"])

    def test_uri_payload_form_accepted(self):
        from rrcp.auth import decode_cap

        token = self.authority.mint("write", self.grantee.hash)
        delta = decode_cap(token).to_payload()
        payload = paper.seal_uri(
            self.receiver,
            self.sender,
            paper.TITLE_DACAR_DELTA,
            delta,
            timestamp=float(T0),
        )
        self._queue_job([token], payload=payload.encode("ascii"))
        receipts = self._drain()
        self.assertEqual([r.status for r in receipts], ["delivered"])
        self.assertTrue(
            self.policy.engine.evaluate(share_object("policy"), "write", self.grantee.hash)
        )

    def test_accepted_titles_constant(self):
        self.assertEqual(ACCEPTED_TITLES, frozenset(("dacar/sync/delta", "dacar/sync/batch")))


if __name__ == "__main__":
    unittest.main()
