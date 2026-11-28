import os
import tempfile
import unittest

from rrcp.sync.delta import DeltaError, DeltaWriter
from rrcp.sync.engine import (
    ApplyResult,
    ManifestDecision,
    SyncEngine,
    build_manifest,
    conflict_name,
    parse_manifest,
)
from rrcp.sync.index import FileEntry, SyncIndex, Verdict, compare_vectors

T0 = 1795679000
NOW = T0 + 1000


def make_engine(name, node, now=NOW, persist_path=None):
    tmp = tempfile.TemporaryDirectory()
    index = SyncIndex(share="notes", root=tmp.name, node=node)
    engine = SyncEngine(index, tmp.name, now=now, persist_path=persist_path)
    return tmp, index, engine


def write(engine, rel, data, mtime=T0):
    full = os.path.join(engine.root, rel.replace("/", os.sep))
    os.makedirs(os.path.dirname(full) or engine.root, exist_ok=True)
    with open(full, "wb") as handle:
        handle.write(data)
    os.utime(full, (mtime, mtime))
    return full


class ConflictNameTests(unittest.TestCase):
    def test_syncthing_compatible_naming(self):
        self.assertEqual(
            conflict_name("notes/gear.md", "tdeck", 1795679520),
            "notes/gear.sync-conflict-20261126-075200-tdeck.md",
        )

    def test_no_extension(self):
        self.assertEqual(
            conflict_name("Dockerfile", "oe", 0),
            "Dockerfile.sync-conflict-19700101-000000-oe",
        )


class ManifestTests(unittest.TestCase):
    def test_build_parse_manifest_roundtrip(self):
        entries = [
            FileEntry(path="b.md", sha256="1" * 64, mtime=2, size=2, ver={"a": 1}),
            FileEntry(path="a.md", sha256="2" * 64, mtime=1, size=1, ver={"a": 2}),
        ]
        payload = build_manifest(entries)
        parsed = parse_manifest(payload)
        self.assertEqual([entry.path for entry in parsed], ["a.md", "b.md"])


class ReceiveManifestTests(unittest.TestCase):
    def test_remote_new_paths_are_pulled(self):
        _, _, alice = make_engine("lilleoe", "alice")
        _, index_b, bob = make_engine("tdeck", "bob")
        write(bob, "new.md", b"from bob", mtime=T0)
        bob.scan()
        decision = alice.receive_manifest(bob.manifest_payload())
        self.assertEqual(decision.pull, ["new.md"])
        self.assertEqual(decision.delta, b"")
        self.assertEqual(decision.conflicts, [])

    def test_local_newer_content_is_pushed_as_delta(self):
        _, _, alice = make_engine("lilleoe", "alice")
        _, index_b, bob = make_engine("tdeck", "bob")
        write(alice, "mine.md", b"alice was here", mtime=T0)
        alice.scan()  # alice:1
        # bob synced alice's v1 earlier, then edited his own copy on disk
        index_b.entries["mine.md"] = FileEntry(
            path="mine.md", sha256="0" * 64, mtime=T0, size=3, ver={"alice": 1, "bob": 1}
        )
        write(bob, "mine.md", b"bob's follow-up edit", mtime=T0 + 5)
        bob.scan()  # bob:2, dominates alice:1
        decision = bob.receive_manifest(alice.manifest_payload())
        self.assertEqual(decision.pull, [])
        self.assertIn(b"#! rncp-file", decision.delta)
        self.assertIn(b"mine.md", decision.delta)
        self.assertIn(b"bob's follow-up edit", decision.delta)

    def test_remote_tombstone_of_unknown_path_is_ignored(self):
        _, _, alice = make_engine("lilleoe", "alice")
        _, index_b, bob = make_engine("tdeck", "bob")
        index_b.bump_entry("gone.md", sha256="", mtime=T0, size=0, deleted=True)
        decision = alice.receive_manifest(bob.manifest_payload())
        self.assertEqual(decision.pull, [])
        self.assertEqual(decision.delta, b"")

    def test_same_content_different_history_is_conflict_without_pull(self):
        _, _, alice = make_engine("lilleoe", "alice")
        _, index_b, bob = make_engine("tdeck", "bob")
        write(alice, "same.md", b"identical", mtime=T0)
        alice.scan()
        write(bob, "same.md", b"identical", mtime=T0)
        bob.scan()
        decision = bob.receive_manifest(alice.manifest_payload())
        self.assertEqual(decision.pull, [])
        self.assertEqual(decision.conflicts, ["same.md"])

    def test_concurrent_edits_pull_and_conflict(self):
        _, _, alice = make_engine("lilleoe", "alice")
        _, index_b, bob = make_engine("tdeck", "bob")
        write(alice, "hot.md", b"alice edit", mtime=T0)
        alice.scan()
        write(bob, "hot.md", b"bob edit", mtime=T0)
        bob.scan()
        decision = bob.receive_manifest(alice.manifest_payload())
        self.assertIn("hot.md", decision.pull)
        self.assertIn("hot.md", decision.conflicts)


class ApplyDeltaTests(unittest.TestCase):
    def test_new_file_written_atomically_with_dirs(self):
        _, index, engine = make_engine("lilleoe", "alice")
        payload = _delta("deep/nested/file.md", b"payload", mtime=T0, ver={"bob": 1})
        result = engine.apply_delta(payload)
        self.assertEqual(result.written, ["deep/nested/file.md"])
        with open(os.path.join(engine.root, "deep/nested/file.md"), "rb") as handle:
            self.assertEqual(handle.read(), b"payload")
        entry = index.entries["deep/nested/file.md"]
        self.assertEqual(entry.ver, {"bob": 1})
        # receiving is not an edit: no local counter was bumped
        self.assertNotIn("alice", entry.ver)
        # staging dir left empty
        staging = os.path.join(engine.root, ".rrcp-tmp")
        self.assertEqual(os.listdir(staging), [])

    def test_local_newer_delta_rejected(self):
        _, index, engine = make_engine("lilleoe", "alice")
        write(engine, "hot.md", b"alice v1 then v2", mtime=T0)
        engine.scan()  # alice:1
        # alice edits again: alice strictly dominates bob's stale delta
        index.bump_entry("hot.md", sha256=index.entries["hot.md"].sha256, mtime=T0 + 5, size=17)
        payload = _delta("hot.md", b"stale bob content", mtime=T0, ver={"alice": 1})
        result = engine.apply_delta(payload)
        self.assertEqual(result.rejected, ["hot.md"])
        with open(os.path.join(engine.root, "hot.md"), "rb") as handle:
            self.assertEqual(handle.read(), b"alice v1 then v2")
        self.assertNotIn("hot.md", result.written)

    def test_conflicting_edit_preserves_loser(self):
        _, index, engine = make_engine("tdeck", "tdeck")
        write(engine, "hot.md", b"tdeck edit", mtime=T0)
        engine.scan()
        payload = _delta("hot.md", b"alice edit", mtime=T0, ver={"alice": 1})
        result = engine.apply_delta(payload)
        self.assertEqual(result.conflicts, [("hot.md", "hot.sync-conflict-20261126-080000-tdeck.md")])
        # incoming version wins the canonical path
        with open(os.path.join(engine.root, "hot.md"), "rb") as handle:
            self.assertEqual(handle.read(), b"alice edit")
        self.assertEqual(index.entries["hot.md"].ver, {"alice": 1})
        # the loser is preserved verbatim
        loser = os.path.join(engine.root, "hot.sync-conflict-20261126-080000-tdeck.md")
        with open(loser, "rb") as handle:
            self.assertEqual(handle.read(), b"tdeck edit")

    def test_identical_content_adopts_history_without_write(self):
        _, index, engine = make_engine("lilleoe", "alice")
        write(engine, "same.md", b"identical", mtime=T0)
        engine.scan()
        payload = _delta("same.md", b"identical", mtime=T0 + 5, ver={"bob": 3, "alice": 1})
        result = engine.apply_delta(payload)
        self.assertEqual(result.written, ["same.md"])
        entry = index.entries["same.md"]
        self.assertEqual(entry.ver, {"bob": 3, "alice": 1})
        self.assertEqual(entry.mtime, T0 + 5)

    def test_equal_vectors_divergent_content_keeps_ours(self):
        _, index, engine = make_engine("lilleoe", "alice")
        write(engine, "odd.md", b"ours", mtime=T0)
        engine.scan()
        # fabricate a delta claiming the same vector but different content
        payload = _delta("odd.md", b"theirs", mtime=T0, ver={"alice": 1})
        result = engine.apply_delta(payload)
        self.assertEqual(result.rejected, ["odd.md"])
        with open(os.path.join(engine.root, "odd.md"), "rb") as handle:
            self.assertEqual(handle.read(), b"ours")

    def test_tombstone_resurrection_when_delta_newer(self):
        _, index, engine = make_engine("lilleoe", "alice")
        index.bump_entry("back.md", sha256="", mtime=T0, size=0, deleted=True)
        payload = _delta("back.md", b"alive again", mtime=T0 + 5, ver={"bob": 1})
        result = engine.apply_delta(payload)
        self.assertEqual(result.written, ["back.md"])
        self.assertFalse(index.entries["back.md"].deleted)

    def test_our_newer_tombstone_rejects_file(self):
        _, index, engine = make_engine("lilleoe", "alice")
        # local deletion history strictly dominates bob's file version
        index.bump_entry("gone.md", sha256="", mtime=T0, size=0, deleted=True)
        index.bump_entry("gone.md", sha256="", mtime=T0 + 50, size=0, deleted=True)
        payload = _delta("gone.md", b"zombie", mtime=T0, ver={"alice": 1})
        result = engine.apply_delta(payload)
        self.assertEqual(result.rejected, ["gone.md"])
        self.assertTrue(index.entries["gone.md"].deleted)
        self.assertFalse(os.path.exists(os.path.join(engine.root, "gone.md")))

    def test_strictly_newer_deletion_removes_file(self):
        _, index, engine = make_engine("lilleoe", "alice")
        write(engine, "doomed.md", b"data", mtime=T0)
        engine.scan()  # alice:1
        # bob synced alice's v1 and then deleted his copy: bob's tombstone
        # strictly dominates alice's current version
        tomb = DeltaWriter()
        tomb.add_deletion("doomed.md", mtime=T0 + 10, ver={"alice": 1, "bob": 2})
        result = engine.apply_delta(tomb.getvalue())
        self.assertEqual(result.deleted, ["doomed.md"])
        self.assertFalse(os.path.exists(os.path.join(engine.root, "doomed.md")))
        self.assertTrue(index.entries["doomed.md"].deleted)
        self.assertEqual(index.entries["doomed.md"].ver, {"alice": 1, "bob": 2})

    def test_stale_deletion_ignored(self):
        _, index, engine = make_engine("lilleoe", "alice")
        write(engine, "alive.md", b"data", mtime=T0)
        engine.scan()  # alice:1
        stale = DeltaWriter()
        stale.add_deletion("alive.md", mtime=T0 - 100, ver={"bob": 1})
        result = engine.apply_delta(stale.getvalue())
        # incomparable tombstone never destroys content
        self.assertEqual(result.deleted, [])
        self.assertEqual(result.rejected, ["alive.md"])
        self.assertTrue(os.path.exists(os.path.join(engine.root, "alive.md")))

    def test_deletion_of_unknown_path_adopted(self):
        _, index, engine = make_engine("lilleoe", "alice")
        tomb = DeltaWriter()
        tomb.add_deletion("never-had.md", mtime=T0, ver={"bob": 4})
        result = engine.apply_delta(tomb.getvalue())
        self.assertEqual(result.deleted, ["never-had.md"])
        self.assertTrue(index.entries["never-had.md"].deleted)

    def test_write_through_symlinked_directory_rejected(self):
        # §8 symlink containment: an inbound delta must not write through
        # a symlinked directory component to anywhere outside the root
        _, index, engine = make_engine("lilleoe", "alice")
        outside = tempfile.mkdtemp(prefix="rrcp-escape-")
        self.addCleanup(lambda: __import__("shutil").rmtree(outside, ignore_errors=True))
        os.symlink(outside, os.path.join(engine.root, "link"))
        payload = _delta("link/evil.md", b"pwned", mtime=T0, ver={"bob": 1})
        with self.assertRaises(DeltaError):
            engine.apply_delta(payload)
        self.assertEqual(os.listdir(outside), [])
        self.assertNotIn("link/evil.md", index.entries)

    def test_deletion_through_symlinked_directory_rejected(self):
        _, index, engine = make_engine("lilleoe", "alice")
        outside = tempfile.mkdtemp(prefix="rrcp-escape-")
        self.addCleanup(lambda: __import__("shutil").rmtree(outside, ignore_errors=True))
        with open(os.path.join(outside, "victim.md"), "wb") as handle:
            handle.write(b"outside data")
        os.symlink(outside, os.path.join(engine.root, "link"))
        # a stale entry pretends the victim was once synced under link/
        index.bump_entry("link/victim.md", sha256="2" * 64, mtime=T0, size=12)
        tomb = DeltaWriter()
        tomb.add_deletion("link/victim.md", mtime=T0, ver={"alice": 1, "bob": 9})
        with self.assertRaises(DeltaError):
            engine.apply_delta(tomb.getvalue())
        self.assertTrue(os.path.exists(os.path.join(outside, "victim.md")))


class EndToEndConvergenceTests(unittest.TestCase):
    def test_bidirectional_convergence(self):
        _, index_a, alice = make_engine("lilleoe", "alice")
        _, index_b, bob = make_engine("tdeck", "bob")

        write(alice, "shared.md", b"v1", mtime=T0)
        alice.scan()
        decision = bob.receive_manifest(alice.manifest_payload())
        for path in decision.pull:
            _apply_pull(alice, bob, path)
        self.assertEqual(bob.index.entries["shared.md"].sha256, alice.index.entries["shared.md"].sha256)

        # both edit concurrently -> conflict on bob's side, alice keeps hers
        write(alice, "shared.md", b"alice v2", mtime=T0 + 10)
        alice.scan()
        write(bob, "shared.md", b"bob v2", mtime=T0 + 10)
        bob.scan()
        decision_b = bob.receive_manifest(alice.manifest_payload())
        self.assertIn("shared.md", decision_b.conflicts)
        for path in decision_b.pull:
            _apply_pull(alice, bob, path)
        with open(os.path.join(bob.root, "shared.md"), "rb") as handle:
            self.assertEqual(handle.read(), b"alice v2")
        self.assertTrue(
            os.path.exists(os.path.join(bob.root, "shared.sync-conflict-20261126-080000-bob.md"))
        )

        # bob's local conflict-losers are ignored by the scanner (mandatory
        # ignore), so alice's canonical file converges
        decision_a = alice.receive_manifest(bob.manifest_payload())
        self.assertEqual(decision_a.pull, [])


def _apply_pull(source_engine, target_engine, path):
    """Simulate a sync-pull round trip between two engines."""
    delta = source_engine.build_pull_delta([path])
    target_engine.apply_delta(delta)


class IndexPersistenceTests(unittest.TestCase):
    def test_apply_delta_persists_and_restart_resumes(self):
        base = tempfile.mkdtemp(prefix="rrcp-persist-")
        self.addCleanup(lambda: __import__("shutil").rmtree(base, ignore_errors=True))
        index_path = os.path.join(base, "state", "sync-notes.ndb")
        _, _, engine = make_engine("lilleoe", "alice", persist_path=index_path)
        payload = _delta("kept.md", b"persisted", mtime=T0, ver={"bob": 1})
        engine.apply_delta(payload)
        self.assertTrue(os.path.exists(index_path))
        # a fresh daemon (new engine + fresh index) resumes from §6.1 state
        reloaded = SyncIndex.parse(open(index_path).read())
        reloaded.node = "alice"
        restarted = SyncEngine(reloaded, engine.root, now=NOW, persist_path=index_path)
        self.assertIn("kept.md", restarted.index.entries)
        self.assertEqual(restarted.index.entries["kept.md"].ver, {"bob": 1})
        # the on-disk file matches the resumed entry, so the scanner does
        # NOT re-version existing files after a restart
        result = restarted.scan()
        self.assertEqual(result.changed, [])

    def test_scan_persists_new_files(self):
        base = tempfile.mkdtemp(prefix="rrcp-persist2-")
        self.addCleanup(lambda: __import__("shutil").rmtree(base, ignore_errors=True))
        index_path = os.path.join(base, "sync-notes.ndb")
        _, index, engine = make_engine("lilleoe", "alice", persist_path=index_path)
        doc = os.path.join(engine.root, "doc.md")
        with open(doc, "wb") as handle:
            handle.write(b"local edit")
        os.utime(doc, (T0, T0))
        engine.scan()
        reloaded = SyncIndex.parse(open(index_path).read())
        self.assertIn("doc.md", reloaded.entries)
        self.assertEqual(reloaded.entries["doc.md"].ver, {"alice": 1})

    def test_no_persist_path_keeps_engine_memory_only(self):
        _, _, engine = make_engine("lilleoe", "alice")
        self.assertIsNone(engine.persist_path)
        engine.apply_delta(_delta("x.md", b"x", mtime=T0, ver={"b": 1}))
        # nothing written outside the share (the staging dir is normal)
        top_level = [name for name in os.listdir(engine.root) if name != ".rrcp-tmp"]
        self.assertEqual(top_level, ["x.md"])


def _delta(path, data, mtime, ver):
    writer = DeltaWriter()
    writer.add_file(path, data, mtime=mtime, ver=ver)
    return writer.getvalue()


if __name__ == "__main__":
    unittest.main()
