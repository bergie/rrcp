"""The ``rrcp`` enqueue CLI's ``cmd=lxm`` path (SPEC.md §9) end to end.

Mints a real Dacar grant, seals it into a paper message via the CLI
(``--policy-token`` + ``--peer-public-key``), then feeds the queued
envelope to a receiver's dispatcher — the full outbound-to-inbound loop
of §9.1/§9.2: the sealed grant survives the CLI, the receiver unseals it
with its own identity, and the delta merges into the receiver's policy
state. Also pins the argument validation failures.
"""

import os
import tempfile
import unittest.mock

import RNS

from rrcp.auth import ShareAuthority, SharePolicy, share_object
from rrcp.commands.lxm import build_lxm_handler
from rrcp.dispatcher import Dispatcher
from rrcp.spool import Spool

SALT = bytes(range(32))
T0 = 1795679000

RELATION_WRITE = "write"


def _identity():
    identity = RNS.Identity()
    identity.create_keys()
    return identity


class LxmEnqueueCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="rrcp-lxm-cli-")
        self.owner = _identity()
        self.sender = _identity()
        self.receiver = _identity()
        self.grantee = _identity()
        self.authority = ShareAuthority("policy", self.owner, salt=SALT)
        for identity, name in (
            (self.sender, "sender.identity"),
            (self.receiver, "receiver.identity"),
        ):
            identity.to_file(os.path.join(self.tmp.name, name))

    def tearDown(self):
        self.tmp.cleanup()

    def _receiver_dispatcher(self):
        spool = Spool(os.path.join(self.tmp.name, "receiver-spool"))
        policy = SharePolicy(
            self.owner.hash, salt=SALT, owner_public_key=self.owner.sig_pub_bytes
        )
        handlers = {"lxm": build_lxm_handler(policy, self.receiver)}
        return Dispatcher(spool, policy, handlers, now=T0 + 60), policy

    def test_enqueue_seals_and_dispatch_merges(self):
        from rrcp import enqueue

        token = self.authority.mint(RELATION_WRITE, self.grantee.hash)
        sender_spool = os.path.join(self.tmp.name, "sender-spool")
        Spool(sender_spool)
        with unittest.mock.patch("time.time", lambda: T0):
            code = enqueue.main(
                [
                    "--spool", sender_spool,
                    "--identity", os.path.join(self.tmp.name, "sender.identity"),
                    "--owner-key", self.owner_file(),
                    "--salt", SALT.hex(),
                    "--peer", self.sender.hash.hex(),  # any routable dst
                    "--cmd", "lxm",
                    "--grade", "G",
                    "--policy-token", token,
                    "--peer-public-key", self.receiver.get_public_key().hex(),
                ]
            )
        self.assertEqual(code, 0)
        jobs = Spool(sender_spool).jobs("tx")
        self.assertEqual(len(jobs), 1)
        envelope = jobs[0][0]
        self.assertEqual(envelope.cmd, "lxm")
        self.assertGreater(len(envelope.payload), 0)

        # deliver the queued bytes into the receiver's rx/ and dispatch
        dispatcher, policy = self._receiver_dispatcher()
        dispatcher.spool.receive(envelope.serialize())
        receipts = dispatcher.process_rx(bearer="sneakernet")
        self.assertEqual([r.status for r in receipts], ["delivered"])
        self.assertTrue(
            policy.engine.evaluate(share_object("policy"), RELATION_WRITE, self.grantee.hash)
        )

    def test_paper_file_payload_passes_through(self):
        from rrcp import enqueue
        from rrcp.commands.lxm import seal_policy_payload

        token = self.authority.mint(RELATION_WRITE, self.grantee.hash)
        paper_path = os.path.join(self.tmp.name, "grant.lxm")
        with open(paper_path, "wb") as handle:
            handle.write(
                seal_policy_payload(
                    self.receiver, self.sender, [token], timestamp=float(T0)
                )
            )
        sender_spool = os.path.join(self.tmp.name, "sender-spool2")
        Spool(sender_spool)
        with unittest.mock.patch("time.time", lambda: T0):
            code = enqueue.main(
                [
                    "--spool", sender_spool,
                    "--identity", os.path.join(self.tmp.name, "sender.identity"),
                    "--owner-key", self.owner_file(),
                    "--salt", SALT.hex(),
                    "--peer", self.sender.hash.hex(),
                    "--cmd", "lxm",
                    "--paper-file", paper_path,
                ]
            )
        self.assertEqual(code, 0)
        jobs = Spool(sender_spool).jobs("tx")
        self.assertEqual(len(jobs), 1)
        envelope = jobs[0][0]

        dispatcher, policy = self._receiver_dispatcher()
        dispatcher.spool.receive(envelope.serialize())
        receipts = dispatcher.process_rx(bearer="sneakernet")
        self.assertEqual([r.status for r in receipts], ["delivered"])
        self.assertTrue(
            policy.engine.evaluate(share_object("policy"), RELATION_WRITE, self.grantee.hash)
        )

    def test_missing_payload_source_rejected(self):
        from rrcp import enqueue

        with self.assertRaises(SystemExit) as ctx:
            enqueue.main(
                [
                    "--spool", os.path.join(self.tmp.name, "s"),
                    "--identity", os.path.join(self.tmp.name, "sender.identity"),
                    "--owner-key", self.owner_file(),
                    "--salt", SALT.hex(),
                    "--peer", self.sender.hash.hex(),
                    "--cmd", "lxm",
                ]
            )
        self.assertEqual(ctx.exception.code, 2)

    def test_policy_token_without_peer_key_rejected(self):
        from rrcp import enqueue

        token = self.authority.mint(RELATION_WRITE, self.grantee.hash)
        with self.assertRaises(SystemExit) as ctx:
            enqueue.main(
                [
                    "--spool", os.path.join(self.tmp.name, "s"),
                    "--identity", os.path.join(self.tmp.name, "sender.identity"),
                    "--owner-key", self.owner_file(),
                    "--salt", SALT.hex(),
                    "--peer", self.sender.hash.hex(),
                    "--cmd", "lxm",
                    "--policy-token", token,
                ]
            )
        self.assertEqual(ctx.exception.code, 2)

    def owner_file(self):
        path = os.path.join(self.tmp.name, "owner.identity")
        if not os.path.exists(path):
            self.owner.to_file(path)
        return path


if __name__ == "__main__":
    unittest.main()
