"""Out-of-band provisioning pair (§9.4) and §5 receipt paper fields.

Covers the ``state/anchors`` / ``state/cap-salt`` provisioning pair:
resolution order (state files win over CLI arguments), the absent-file
fallback to the local identity, the fail-closed empty-anchors state, and
multi-anchor policies. Also covers the §5 receipt's ``paper`` fields —
the unsealed contents a ``cmd=lxm`` job surfaces so hosts whose policy
store lives above the dispatcher can apply the same verified operations.
"""

import os
import tempfile
import unittest

import RNS

from rrcp import Dispatcher, Envelope, RELATION_WRITE, ShareAuthority, SharePolicy, Spool
from rrcp import provisioning
from rrcp.commands.lxm import build_lxm_handler, seal_policy_payload
from rrcp.provisioning import ProvisioningError, policy_from_spool
from tests.support import make_owner

SALT = bytes(range(32))
NOW = 1795680000


def peer(seed=3):
    return bytes(range(seed, seed + 16))


class ProvisioningPairTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.spool_root = os.path.join(self._tmp.name, "spool")
        os.makedirs(self.spool_root, exist_ok=True)

    def test_round_trips(self):
        provisioning.write_anchors(self.spool_root, [peer(1), peer(4)])
        provisioning.write_salt(self.spool_root, SALT)
        self.assertEqual(
            provisioning.load_anchors(self.spool_root), [peer(1), peer(4)]
        )
        self.assertEqual(provisioning.load_salt(self.spool_root), SALT)

    def test_absent_files(self):
        self.assertIsNone(provisioning.load_anchors(self.spool_root))
        self.assertIsNone(provisioning.load_salt(self.spool_root))

    def test_malformed_files_rejected(self):
        provisioning.write_anchors(self.spool_root, ["not-a-hash"])
        with self.assertRaises(ProvisioningError):
            provisioning.load_anchors(self.spool_root)
        with open(provisioning.salt_path(self.spool_root), "w") as handle:
            handle.write("zz\n")
        with self.assertRaises(ProvisioningError):
            provisioning.load_salt(self.spool_root)

    def test_policy_from_spool_prefers_files(self):
        owner_identity, _ = make_owner()
        owner_hash = owner_identity.hash
        provisioning.write_anchors(self.spool_root, [owner_hash])
        provisioning.write_salt(self.spool_root, SALT)
        # a CLI salt that differs from the provisioned one: the file wins
        policy = policy_from_spool(
            self.spool_root,
            owner_hash=owner_hash,
            salt=bytes(32),
            owner_public_key=owner_identity.sig_pub_bytes,
        )
        self.assertEqual(policy.salt, SALT)
        self.assertEqual(policy.anchors, (owner_hash,))

    def test_absent_anchors_fall_back_to_local_identity(self):
        local = peer(9)
        policy = policy_from_spool(self.spool_root, identity_hash=local)
        self.assertEqual(policy.anchors, (local,))

    def test_empty_anchors_fail_closed(self):
        provisioning.write_anchors(self.spool_root, [])
        policy = policy_from_spool(self.spool_root)
        self.assertEqual(policy.anchors, ())
        # every authorize fails closed, even with a syntactically valid cap
        with self.assertRaises(Exception):
            policy.authorize("sync-delta", "", peer(3), "notes")

    def test_multi_anchor_policy_authorizes_both_owners(self):
        owner_a, hash_a = make_owner()
        owner_b, hash_b = make_owner(bytes((i * 3 + 1) % 256 for i in range(64)))
        policy = SharePolicy(
            (hash_a, hash_b),
            salt=SALT,
            owner_public_key={hash_a: owner_a.sig_pub_bytes, hash_b: owner_b.sig_pub_bytes},
        )
        sender = peer(3)
        authority_a = ShareAuthority("notes", owner_a, salt=SALT)
        authority_b = ShareAuthority("notes", owner_b, salt=SALT)
        policy.authorize("sync-delta", authority_a.mint(RELATION_WRITE, sender), sender, "notes")
        policy.authorize("sync-delta", authority_b.mint(RELATION_WRITE, sender), sender, "notes")


class ReceiptPaperFieldsTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.spool = Spool(os.path.join(self._tmp.name, "spool"))
        self.owner_identity, owner_hash = make_owner()
        self.peer_hash = peer()
        self.policy = SharePolicy(
            owner_hash, salt=SALT, owner_public_key=self.owner_identity.sig_pub_bytes
        )
        self.authority = ShareAuthority("notes", self.owner_identity, salt=SALT)
        self.identity = RNS.Identity()
        self.handlers = {"lxm": build_lxm_handler(self.policy, self.identity)}
        self.dispatcher = Dispatcher(self.spool, self.policy, self.handlers, now=NOW)

    def receive(self, envelope):
        return self.spool.receive(envelope.serialize())

    def test_delivered_job_surfaces_unsealed_paper(self):
        delta_hex = self.authority.mint(RELATION_WRITE, peer(4))
        payload = seal_policy_payload(
            self.identity, self.owner_identity, [delta_hex], timestamp=1700000000.0
        )
        envelope = Envelope(
            {
                "v": "1",
                "id": "019a4f12",
                "grade": "G",
                "src": self.owner_identity.hash.hex(),
                "dst": "8f3a1c9b2e4d7011aabbccddeeff0011",
                "created": str(NOW),
                "ttl": "3628800",
                "cmd": "lxm",
                "args": "",
                # the §9 policy-traffic scoping: an execute grant on
                # rrcp:cmd:lxm for the sender
                "cap": self.authority.mint_command("lxm", self.owner_identity.hash),
            },
            payload,
        )
        self.receive(envelope)
        receipts = self.dispatcher.process_rx(
            sender_hash=self.owner_identity.hash,
        )
        self.assertEqual(receipts[0].status, "delivered")
        self.assertEqual(receipts[0].paper["title"], "dacar/sync/delta")
        self.assertEqual(receipts[0].paper["source"], self.owner_identity.hash.hex())
        self.assertTrue(receipts[0].paper["content"])
        # the delta also merged into the dispatcher's own policy
        self.assertTrue(self.policy.state)


if __name__ == "__main__":
    unittest.main()
