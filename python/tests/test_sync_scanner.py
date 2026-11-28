import os
import tempfile
import unittest

from rrcp.sync.index import SyncIndex
from rrcp.sync.scanner import ScanResult, ShareScanner, hash_file, is_ignored

T0 = 1795679000


class ScannerTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = self._tmp.name
        self.index = SyncIndex(share="notes", root=self.root, node="tdeck")
        self.scanner = ShareScanner(self.index, self.root, now=T0)

    def _write(self, rel, data, mtime=T0):
        full = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as handle:
            handle.write(data)
        os.utime(full, (mtime, mtime))
        return full

    def test_new_files_are_versioned_once(self):
        self._write("gear/anchor-watch.md", b"anchor")
        result = self.scanner.scan()
        self.assertEqual([entry.path for entry in result.changed], ["gear/anchor-watch.md"])
        entry = self.index.entries["gear/anchor-watch.md"]
        self.assertEqual(entry.ver, {"tdeck": 1})
        self.assertEqual(entry.sha256, hash_file(os.path.join(self.root, "gear/anchor-watch.md")))
        # idempotent: second scan finds no changes
        self.assertEqual(self.scanner.scan().changed, [])

    def test_content_edit_bumps_counter(self):
        full = self._write("a.md", b"one")
        self.scanner.scan()
        os.utime(full, (T0 + 10, T0 + 10))
        self._write("a.md", b"two", mtime=T0 + 10)
        result = self.scanner.scan()
        self.assertEqual(self.index.entries["a.md"].ver, {"tdeck": 2})
        self.assertEqual(len(result.changed), 1)

    def test_mtime_only_change_does_not_bump(self):
        full = self._write("a.md", b"same")
        self.scanner.scan()
        os.utime(full, (T0 + 99, T0 + 99))
        result = self.scanner.scan()
        self.assertEqual(result.changed, [])
        self.assertEqual(self.index.entries["a.md"].mtime, T0 + 99)
        self.assertEqual(self.index.entries["a.md"].ver, {"tdeck": 1})

    def test_deletion_creates_tombstone(self):
        self._write("gone.md", b"bye")
        self.scanner.scan()
        os.remove(os.path.join(self.root, "gone.md"))
        result = self.scanner.scan()
        entry = self.index.entries["gone.md"]
        self.assertTrue(entry.deleted)
        self.assertEqual(entry.ver, {"tdeck": 2})
        self.assertEqual(result.changed, [entry])

    def test_recreated_file_resurrects_entry(self):
        full = self._write("back.md", b"v1")
        self.scanner.scan()
        os.remove(full)
        self.scanner.scan()
        self._write("back.md", b"v2", mtime=T0 + 5)
        self.scanner.scan()
        entry = self.index.entries["back.md"]
        self.assertFalse(entry.deleted)
        self.assertEqual(entry.ver, {"tdeck": 3})

    def test_mandatory_and_configured_ignores(self):
        for rel in (".stfolder/keep", ".stversions/old.md", ".syncthing.a.tmp", ".rrcp-tmp/x"):
            self._write(rel, b"x")
        self._write(".hidden.md", b"x")
        self._write("scratch.tmp", b"x")
        self._write("keep.md", b"keep")
        self.scanner.scan()
        self.assertEqual(list(self.index.entries), ["keep.md"])

    def test_ignored_directories_are_not_descended(self):
        nested = os.path.join(self.root, ".stfolder", "deep")
        os.makedirs(nested)
        with open(os.path.join(nested, "deep.md"), "wb") as handle:
            handle.write(b"x")
        self.scanner.scan()
        self.assertEqual(list(self.index.entries), [])

    def test_oversized_files_skipped_not_versioned(self):
        self.index.max_file_bytes = 4
        self._write("big.md", b"123456")
        self._write("ok.md", b"ok")
        result = self.scanner.scan()
        self.assertEqual(result.skipped, ["big.md"])
        self.assertEqual(list(self.index.entries), ["ok.md"])

    def test_symlinks_are_never_versioned(self):
        # §8: a symlinked file would leak its target into the manifest
        outside = os.path.join(self._tmp.name, "..", "outside-target.md")
        with open(outside, "wb") as handle:
            handle.write(b"secret")
        self.addCleanup(os.remove, outside)
        os.symlink(outside, os.path.join(self.root, "leak.md"))
        self._write("normal.md", b"normal")
        result = self.scanner.scan()
        self.assertNotIn("leak.md", self.index.entries)
        self.assertIn("normal.md", self.index.entries)
        self.assertEqual([entry.path for entry in result.changed], ["normal.md"])

    def test_is_ignored_matches_basename_and_relpath(self):
        self.assertTrue(is_ignored("x.tmp", ("*.tmp",)))
        self.assertTrue(is_ignored("sub/y.tmp", ("*.tmp",)))
        self.assertFalse(is_ignored("notes.md", ("*.tmp",)))


if __name__ == "__main__":
    unittest.main()
