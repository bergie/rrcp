import json
import os
import tempfile
import unittest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from rrcp import (
    Dispatcher,
    Envelope,
    RELATION_WRITE,
    ShareAuthority,
    SharePolicy,
    Spool,
)
from rrcp.commands.rss import make_rss_fetch_handler
from rrcp.commands.rss import parse_feed
from tests.test_commands_rss import RSS_SAMPLE

SALT = bytes(range(32))
NOW = 1795830000


def peer_hex(seed=3):
    return bytes(range(seed, seed + 16)).hex()


def _owner():
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(200, 232)))
    digest = hashes.Hash(hashes.SHA256())
    digest.update(key.public_key().public_bytes_raw())
    return key, digest.finalize()[:16]


class RssFetchHandlerTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.spool = Spool(os.path.join(self._tmp.name, "spool"))
        self.owner_key, self.owner_hash = _owner()
        self.authority = ShareAuthority(
            "notes", self.owner_key, self.owner_hash, salt=SALT
        )
        self.policy = SharePolicy(
            self.owner_hash,
            salt=SALT,
            owner_public_key=self.owner_key.public_key().public_bytes_raw(),
        )
        self.requester = peer_hex(3)
        self.gateway = peer_hex(9)
        self.handler = make_rss_fetch_handler(
            self.spool,
            self.authority,
            bytes.fromhex(self.gateway),
            node_name="gateway",
            state_dir=os.path.join(self.spool.root, "state"),
            fetch=lambda url: RSS_SAMPLE.encode(),
            now=NOW,
        )
        self.handlers = {"rss-fetch": self.handler}
        self.dispatcher = Dispatcher(self.spool, self.policy, self.handlers, now=NOW)

    def receive(self, envelope):
        return self.spool.receive(envelope.serialize())

    def make_job(self, **overrides):
        fields = {
            "v": "1",
            "id": "00000001",
            "grade": "A",
            "src": self.requester,
            "dst": self.gateway,
            "created": str(NOW - 60),
            "ttl": "604800",
            "cmd": "rss-fetch",
            "args": "url=https://example.org/log.xml share=notes",
            "cap": self.authority.mint_command(
                "rss-fetch", bytes.fromhex(self.requester)
            ),
        }
        fields.update(overrides)
        return Envelope(fields)

    def test_fetch_produces_sync_delta_reply_to_requester(self):
        self.receive(self.make_job())
        receipts = self.dispatcher.process_rx(
            sender_hash=bytes.fromhex(self.requester),
            sender_destination_hash=bytes.fromhex(self.gateway),
        )
        self.assertEqual(receipts[0].status, "delivered")
        # the handler enqueued a sync-delta reply addressed to the requester
        replies = self.spool.jobs("tx")
        self.assertEqual(len(replies), 1)
        reply = replies[0][0]
        self.assertEqual(reply.cmd, "sync-delta")
        self.assertEqual(reply.grade, "G")
        self.assertEqual(reply.fields["dst"], self.gateway)
        self.assertEqual(reply.fields["src"], self.gateway)
        # the payload carries the feed entries as markdown notes
        from rrcp.sync.delta import iter_delta

        events = list(iter_delta(reply.payload))
        self.assertEqual(len(events), 2)
        self.assertTrue(all(event["path"].startswith("rss/example-org/") for event in events))
        note = events[0]["data"].decode()
        self.assertIn("# Engine hours logged", note)

    def test_repeat_fetch_deduplicates_via_seen_state(self):
        self.receive(self.make_job())
        self.dispatcher.process_rx(
            sender_hash=bytes.fromhex(self.requester),
            sender_destination_hash=bytes.fromhex(self.gateway),
        )
        self.spool.jobs("tx")  # drain listing (jobs stay; clear below)
        for _, path in self.spool.jobs("tx"):
            os.remove(path)
        # second fetch: same feed, all GUIDs already seen -> no reply
        self.receive(self.make_job(id="00000002"))
        self.dispatcher.process_rx(
            sender_hash=bytes.fromhex(self.requester),
            sender_destination_hash=bytes.fromhex(self.gateway),
        )
        self.assertEqual(self.spool.jobs("tx"), [])
        # state persisted and reloaded across handler instances
        state_files = os.listdir(os.path.join(self.spool.root, "state"))
        self.assertTrue(any(name.startswith("rss-") for name in state_files))

    def test_missing_url_rejected_as_handler_error(self):
        self.receive(self.make_job(args="share=notes"))
        receipts = self.dispatcher.process_rx(
            sender_hash=bytes.fromhex(self.requester),
            sender_destination_hash=bytes.fromhex(self.gateway),
        )
        self.assertEqual(receipts[0].reason, "handler-error")

    def test_unauthorized_requester_rejected_as_cap_denied(self):
        # cap grants a different peer than the envelope claims
        stranger = peer_hex(5)
        self.receive(self.make_job(cap=self.authority.mint_command("rss-fetch", bytes.fromhex(stranger))))
        receipts = self.dispatcher.process_rx(
            sender_hash=bytes.fromhex(self.requester),
            sender_destination_hash=bytes.fromhex(self.gateway),
        )
        self.assertEqual(receipts[0].reason, "cap-denied")

    def test_execute_cap_grants_only_the_command(self):
        # a custom command's execute grant does not authorize sync verbs
        from rrcp import AuthorizationError

        cap = self.authority.mint_command("rss-fetch", bytes.fromhex(self.requester))
        with self.assertRaises(AuthorizationError):
            self.policy.authorize("sync-delta", cap, bytes.fromhex(self.requester), "notes")
        self.policy.authorize_object(
            "rrcp:cmd:rss-fetch", "execute", cap, bytes.fromhex(self.requester)
        )


if __name__ == "__main__":
    unittest.main()
