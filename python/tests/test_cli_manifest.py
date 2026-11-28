import os
import tempfile
import unittest

from rrcp import ShareAuthority
from rrcp.cli import DEFAULT_TTL, manifest_envelope
from rrcp.sync.engine import SyncEngine
from rrcp.sync.index import SyncIndex
from tests.support import make_owner

SALT = bytes(range(32))
NOW = 1795828000


def owner():
    return make_owner()


class ManifestEnvelopeTests(unittest.TestCase):
    def test_each_manifest_is_unique_and_carries_seq(self):
        owner_identity, owner_hash = owner()
        base = tempfile.mkdtemp(prefix="rrcp-manifest-")
        self.addCleanup(lambda: __import__("shutil").rmtree(base, ignore_errors=True))
        index = SyncIndex(share="notes", root=base, node="tdeck")
        engine = SyncEngine(index, base, now=NOW, persist_path=os.path.join(base, "state", "sync-notes.ndb"))
        # a non-empty index: the manifest payload is the serialized index,
        # so without varying args every periodic manifest would carry the
        # identical payload digest and §5 dedup would swallow it (observed
        # live: receivers logged sync-manifest duplicate forever)
        index.bump_entry("gear/anchor-watch.md", sha256="a" * 64, mtime=NOW, size=26)
        engine.persist()
        authority = ShareAuthority("notes", owner_identity, salt=SALT)
        identity = bytes(range(16))
        peer = bytes(range(16, 32))

        first = manifest_envelope(engine, authority, identity, peer, now=NOW)
        self.assertEqual(first.cmd, "sync-manifest")
        self.assertEqual(first.fields["dst"], peer.hex())
        self.assertIn("base_seq=0 new_seq=1", first.fields["args"])

        second = manifest_envelope(engine, authority, identity, peer, now=NOW)
        # distinct full-envelope serializations: the §5 replay marker hashes
        # the whole envelope, so distinct ids/seq args re-process while
        # byte-identical retransmissions dedup (payload digests may match)
        import hashlib

        self.assertNotEqual(
            hashlib.sha256(first.serialize()).hexdigest(),
            hashlib.sha256(second.serialize()).hexdigest(),
        )
        self.assertIn("base_seq=1 new_seq=2", second.fields["args"])
        self.assertEqual(first.grade, "A")
        self.assertEqual(first.fields["ttl"], str(DEFAULT_TTL))
        # the seq bumps are persisted with the index
        reloaded = SyncIndex.parse(open(engine.persist_path).read())
        self.assertEqual(reloaded.seq, 2)


if __name__ == "__main__":
    unittest.main()
