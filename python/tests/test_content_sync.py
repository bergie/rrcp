"""Content-sync receiver tests — profiles/content-sync.md §4.1.

Covers the batch parser (framing, sha256, refs), the ContentStore class
semantics (replace/ttl/append/rev rules), and the authorized dispatch
path: a content-sync envelope with a Dacar write cap on
rrcp:content:feeds applies through the Dispatcher.
"""

import hashlib
import os
import tempfile
import unittest

from rrcp.content import BatchParseError, ContentStore, parse_batch
from rrcp.envelope import Envelope


def slot_ndb(name, rev):
    return f"slot={name}\nrev={rev}\n".encode()


def block(kind, length, fields, payload):
    fields_str = " " + " ".join(f"{k}={v}" for k, v in fields.items()) if fields else ""
    return f"#! {kind} {length}{fields_str}\n".encode() + payload


def sha(payload):
    return hashlib.sha256(payload).hexdigest()


class ParseBatchTests(unittest.TestCase):
    def test_parses_blocks_and_refs(self):
        slot = slot_ndb("weather", 41)
        body = b"# Article\n\nbody text\n"
        payload = (
            block("slot", len(slot), {"name": "weather", "rev": "41", "sha256": sha(slot)}, slot)
            + block(
                "article",
                len(body),
                {"url_hash": "1a2b3c4d5e6f7a8b", "rev": "3", "sha256": sha(body)},
                body,
            )
            + b"refs=feed-x:1a2b3c4d5e6f7a8b feed-y:0badc0de00000000\n"
        )
        blocks, refs = parse_batch(payload)
        self.assertEqual([b.kind for b in blocks], ["slot", "article"])
        self.assertEqual(blocks[0].fields["name"], "weather")
        self.assertEqual(blocks[0].payload, slot)
        self.assertEqual(blocks[1].payload, body)
        self.assertEqual(refs, [("feed-x", "1a2b3c4d5e6f7a8b"), ("feed-y", "0badc0de00000000")])

    def test_sha256_mismatch_rejected(self):
        payload = block("slot", 5, {"name": "x", "rev": "1", "sha256": "00" * 32}, b"AAAAA")
        with self.assertRaises(BatchParseError):
            parse_batch(payload)

    def test_truncated_block_rejected(self):
        payload = block("slot", 100, {"name": "x", "rev": "1"}, b"short")
        with self.assertRaises(BatchParseError):
            parse_batch(payload)

    def test_unparseable_line_rejected(self):
        with self.assertRaises(BatchParseError):
            parse_batch(b"hello world\n")


class ContentStoreTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = self._tmp.name
        self.store = ContentStore(self.root, now=1795679000)

    def test_slot_replace_semantics(self):
        v1 = slot_ndb("weather", 1)
        v3 = slot_ndb("weather", 3)
        for rev, payload in ((1, v1), (3, v3)):
            self.store.apply_batch(
                block(
                    "slot",
                    len(payload),
                    {"name": "weather", "rev": str(rev), "sha256": sha(payload)},
                    payload,
                )
            )
        with open(f"{self.root}/slots/weather.ndb") as handle:
            self.assertIn("rev=3", handle.read())

    def test_slot_older_rev_ignored(self):
        v3 = slot_ndb("weather", 3)
        v1 = slot_ndb("weather", 1)
        self.store.apply_batch(
            block("slot", len(v3), {"name": "weather", "rev": "3", "sha256": sha(v3)}, v3)
        )
        stats = self.store.apply_batch(
            block("slot", len(v1), {"name": "weather", "rev": "1", "sha256": sha(v1)}, v1)
        )
        self.assertEqual(stats["stale"], 1)
        with open(f"{self.root}/slots/weather.ndb") as handle:
            self.assertIn("rev=3", handle.read())

    def test_item_cursor_dedup(self):
        row = b"guid_hash=9f01 url_hash=1a2b3c4d5e6f7a8b title=Hi\n"
        fields = {"slot": "feed-x", "cursor": "1042", "guid_hash": "9f01", "url_hash": "1a2b3c4d5e6f7a8b"}
        first = block("item", len(row), dict(fields, sha256=sha(row)), row)
        self.store.apply_batch(first)
        # the same cursor again: stale
        stats = self.store.apply_batch(first)
        self.assertEqual(stats["stale"], 1)
        # a newer cursor: applied
        newer = block("item", len(row), dict(fields, cursor="1043", sha256=sha(row)), row)
        stats = self.store.apply_batch(newer)
        self.assertEqual(stats["items"], 1)
        self.assertTrue(os.path.exists(f"{self.root}/items/feed-x/1042.ndb"))
        self.assertTrue(os.path.exists(f"{self.root}/items/feed-x/1043.ndb"))

    def test_article_rev_semantics(self):
        body1 = b"# v1\n"
        body2 = b"# v2\n"
        self.store.apply_batch(
            block("article", len(body1), {"url_hash": "1a2b3c4d5e6f7a8b", "rev": "1", "sha256": sha(body1)}, body1)
        )
        stats = self.store.apply_batch(
            block("article", len(body1), {"url_hash": "1a2b3c4d5e6f7a8b", "rev": "1", "sha256": sha(body1)}, body1)
        )
        self.assertEqual(stats["stale"], 1)
        self.store.apply_batch(
            block("article", len(body2), {"url_hash": "1a2b3c4d5e6f7a8b", "rev": "2", "sha256": sha(body2)}, body2)
        )
        with open(f"{self.root}/web/1a2b3c4d5e6f7a8b/body.md", "rb") as handle:
            self.assertEqual(handle.read(), body2)
        with open(f"{self.root}/web/1a2b3c4d5e6f7a8b/meta.ndb") as handle:
            self.assertIn("rev=2", handle.read())

    def test_bad_url_hash_rejected(self):
        body = b"# x\n"
        stats = self.store.apply_batch(
            block("article", len(body), {"url_hash": "ZZZZ", "rev": "1", "sha256": sha(body)}, body)
        )
        self.assertEqual(stats["invalid"], 1)
        self.assertFalse(os.path.exists(f"{self.root}/web"))

    def test_malformed_record_counted_invalid_not_stale(self):
        # a missing rev is a validation failure (invalid), not an older
        # revision (stale); it is dropped alone per the Dacar §11.2.4
        # batch precedent and must not touch the store
        payload = block("slot", 8, {"name": "weather"}, b"nonsense")
        stats = self.store.apply_batch(payload)
        self.assertEqual(stats["invalid"], 1)
        self.assertEqual(stats["stale"], 0)
        self.assertFalse(os.path.exists(f"{self.root}/slots/weather.ndb"))

    def test_malformed_item_cursor_counted_invalid(self):
        row = b"guid_hash=9f01\n"
        stats = self.store.apply_batch(
            block("item", len(row), {"slot": "feed-x", "cursor": "abc"}, row)
        )
        self.assertEqual(stats["invalid"], 1)
        self.assertFalse(os.path.exists(f"{self.root}/items"))

    def test_refs_recorded(self):
        body = b"# x\n"
        self.store.apply_batch(
            block("article", len(body), {"url_hash": "1a2b3c4d5e6f7a8b", "rev": "1", "sha256": sha(body)}, body)
            + b"refs=feed-x:1a2b3c4d5e6f7a8b\n"
        )
        with open(f"{self.root}/state/refs.tsv") as handle:
            self.assertEqual(handle.read(), "feed-x\t1a2b3c4d5e6f7a8b\n")


class DispatcherContentSyncTests(unittest.TestCase):
    """A content-sync envelope with a Dacar write cap dispatches into the
    store; without the cap it is rejected."""

    def setUp(self):
        from rrcp import Dispatcher, ShareAuthority, SharePolicy, Spool
        from rrcp.cli import build_handlers

        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = self._tmp.name
        self.owner = __import__("RNS").Identity()
        self.peer = __import__("RNS").Identity()
        self.salt = bytes(range(32))
        spool = Spool(self.base + "/spool")
        policy = SharePolicy(
            self.owner.hash,
            salt=self.salt,
            owner_public_key=self.owner.get_public_key()[32:],
        )
        store = ContentStore(self.base + "/content", now=1795679000)
        handlers = build_handlers({}, spool, self.peer.hash, policy=policy, content_store=store)
        self.dispatcher = Dispatcher(spool, policy, handlers, now=1795679000)
        self.spool = spool
        self.store = store
        self.authority = ShareAuthority("feeds", self.owner, salt=self.salt)

    def _mint(self, relation):
        # content objects live under rrcp:content:, not rrcp:sync:; the
        # feed-x slot maps to the feeds collection (§ auth: slot prefix)
        return self.authority.mint_grant(
            "rrcp:content:feeds", relation, self.peer.hash
        )

    def _enqueue(self, cap):
        payload = b"slot=feed-x\nrev=7\n"
        self.spool.receive(
            Envelope(
                {
                    "v": "1",
                    "id": "cacafe01",
                    "grade": "G",
                    "src": self.peer.hash.hex(),
                    "dst": self.peer.hash.hex(),
                    "created": "1795679000",
                    "ttl": "3600",
                    "cmd": "content-sync",
                    "args": "slot=feed-x rev=7",
                    "cap": cap,
                },
                block("slot", len(payload), {"name": "feed-x", "rev": "7", "sha256": sha(payload)}, payload),
            ).serialize()
        )

    def test_dispatch_with_write_cap_applies(self):
        cap = self._mint("write")
        self._enqueue(cap)
        receipts = self.dispatcher.process_rx(sender_hash=self.peer.hash)
        self.assertEqual(receipts[0].status, "delivered")
        self.assertTrue(os.path.exists(f"{self.base}/content/slots/feed-x.ndb"))

    def test_dispatch_with_wrong_cap_rejected(self):
        # a cap granted to a different principal: present, but does not
        # authorize this sender
        import RNS

        outsider = RNS.Identity()
        self._enqueue(self.authority.mint_grant("rrcp:content:feeds", "write", outsider.hash))
        receipts = self.dispatcher.process_rx(sender_hash=self.peer.hash)
        self.assertEqual(receipts[0].status, "rejected")
        self.assertEqual(receipts[0].reason, "cap-denied")
        self.assertFalse(os.path.exists(f"{self.base}/content"))


class ReadOnlyMountTests(unittest.TestCase):
    """A mount without a provisioned write cap cannot mint the proactive
    sync-manifest's cap; the handler skips the reply instead of crashing
    the daemon scan loop."""

    def setUp(self):
        from rrcp import ProvisionedCaps, Spool
        from rrcp.cli import ShareMount, build_handlers
        from rrcp.sync.engine import SyncEngine
        from rrcp.sync.index import SyncIndex

        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = self._tmp.name
        self.owner = __import__("RNS").Identity()
        self.spool = Spool(self.base + "/spool")
        share_root = os.path.join(self.base, "share")
        os.makedirs(share_root, exist_ok=True)
        engine = SyncEngine(SyncIndex(share="notes", root=share_root, node="ro"), share_root)
        # no provisioned tokens at all: every mint raises KeyError
        authority = ProvisionedCaps(
            self.owner.hash,
            bytes(range(32)),
            self.owner.get_public_key()[32:],
            self.owner.hash,
        )
        self.handlers = build_handlers(
            {"notes": ShareMount(engine, authority)},
            self.spool,
            self.owner.hash,
        )

    def test_sync_manifest_without_write_cap_is_skipped(self):
        envelope = Envelope(
            {
                "v": "1",
                "id": "cacafe03",
                "grade": "A",
                "src": self.owner.hash.hex(),
                "dst": self.owner.hash.hex(),
                "created": "1795679000",
                "ttl": "3600",
                "cmd": "sync-manifest",
                "args": "share=notes base_seq=1 new_seq=2",
                "cap": "",
            },
            b"",  # empty manifest: no pulls, no deltas, reply only
        )
        self.handlers["sync-manifest"](
            envelope, {"share": "notes", "base_seq": "1", "new_seq": "2"}
        )
        self.assertEqual(list(self.spool.jobs("tx")), [])


if __name__ == "__main__":
    unittest.main()
