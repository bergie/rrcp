import unittest

from rrcp.sync.index import (
    DEFAULT_IGNORE,
    DELETION_HORIZON_SECONDS,
    FileEntry,
    ShareIndexError,
    SyncIndex,
    Verdict,
    compare_vectors,
    format_ver,
    parse_ver,
)

SAMPLE = (
    "share=notes\n"
    "root=/notes\n"
    "node=tdeck\n"
    "seq=42\n"
    "max_file_bytes=65536\n"
    "ignore=.* *.tmp *.sync-conflict-*\n"
    "\n"
    "path=gear/anchor-watch.md sha256=9a1f000000000000000000000000000000000000000000000000000000000000 mtime=1795679000 size=1420 ver=tdeck:12,lilleoe:8 deleted=0\n"
    "path=logbook/2026-11-26.md sha256=3c8b000000000000000000000000000000000000000000000000000000000000 mtime=1795679410 size=2890 ver=tdeck:13,lilleoe:8 deleted=0\n"
)


def digest(seed):
    return f"{seed:064x}"


class VersionVectorTests(unittest.TestCase):
    def test_parse_and_format_roundtrip(self):
        vector = parse_ver("tdeck:12,lilleoe:8")
        self.assertEqual(vector, {"tdeck": 12, "lilleoe": 8})
        self.assertEqual(format_ver(vector), "lilleoe:8,tdeck:12")

    def test_parse_rejects_malformed_entries(self):
        for value in ("tdeck", "tdeck:", ":12", "tdeck:x", "t deck:1"):
            with self.assertRaises(ShareIndexError):
                parse_ver(value)

    def test_comparison_verdicts(self):
        a = {"tdeck": 12, "lilleoe": 8}
        self.assertEqual(compare_vectors(a, dict(a)), Verdict.EQUAL)
        self.assertEqual(compare_vectors({"tdeck": 13, "lilleoe": 8}, a), Verdict.NEWER)
        self.assertEqual(compare_vectors({"tdeck": 12}, a), Verdict.OLDER)
        self.assertEqual(compare_vectors({"tdeck": 13}, {"lilleoe": 9}), Verdict.CONFLICT)
        # a superset with all-equal counters is still equal
        self.assertEqual(
            compare_vectors({"tdeck": 12, "lilleoe": 8, "other": 0}, a), Verdict.EQUAL
        )

    def test_concurrent_edits_conflict(self):
        mine = {"tdeck": 13, "lilleoe": 8}
        theirs = {"tdeck": 12, "lilleoe": 9}
        self.assertEqual(compare_vectors(mine, theirs), Verdict.CONFLICT)
        self.assertEqual(compare_vectors(theirs, mine), Verdict.CONFLICT)


class FileEntryTests(unittest.TestCase):
    def test_line_roundtrip(self):
        entry = FileEntry(
            path="gear/anchor-watch.md",
            sha256=digest(0x9A1F),
            mtime=1795679000,
            size=1420,
            ver={"tdeck": 12, "lilleoe": 8},
        )
        parsed = FileEntry.from_line(entry.to_line())
        self.assertEqual(parsed.path, entry.path)
        self.assertEqual(parsed.sha256, entry.sha256)
        self.assertEqual(parsed.ver, entry.ver)
        self.assertFalse(parsed.deleted)

    def test_spaces_and_unicode_paths_roundtrip(self):
        for path in (
            "My Notes/2026-11-28 Log.md",
            "notes/Zettelkästen ✓.md",
            'weird "quoted".md',
        ):
            entry = FileEntry(path=path, sha256=digest(1), mtime=1, size=1, ver={"a": 1})
            parsed = FileEntry.from_line(entry.to_line())
            self.assertEqual(parsed.path, path)

    def test_unsafe_paths_rejected(self):
        for path in ("/etc/passwd", "../escape", "ok/../bad", "", "win\\path.md", "a\\../../b"):
            with self.assertRaises(ShareIndexError):
                FileEntry(path=path, sha256=digest(1), mtime=0, size=0, ver={"a": 1})

    def test_malformed_digest_rejected(self):
        with self.assertRaises(ShareIndexError):
            FileEntry(path="a.md", sha256="zz", mtime=0, size=0, ver={"a": 1})


class SyncIndexTests(unittest.TestCase):
    def test_spec_example_parses(self):
        index = SyncIndex.parse(SAMPLE)
        self.assertEqual(index.share, "notes")
        self.assertEqual(index.node, "tdeck")
        self.assertEqual(index.seq, 42)
        self.assertEqual(index.ignore, (".*", "*.tmp", "*.sync-conflict-*"))
        self.assertEqual(len(index.entries), 2)
        self.assertEqual(
            index.entries["gear/anchor-watch.md"].ver, {"tdeck": 12, "lilleoe": 8}
        )

    def test_serialize_sorts_entries_lexicographically(self):
        index = SyncIndex.parse(SAMPLE)
        index.entries["aardvark.md"] = FileEntry(
            path="aardvark.md", sha256=digest(2), mtime=1, size=1, ver={"tdeck": 1}
        )
        lines = index.serialize().split("\n")
        entry_lines = [line for line in lines if line.startswith("path=")]
        paths = [line.split(" ")[0][len("path=") :] for line in entry_lines]
        self.assertEqual(paths, sorted(paths))
        # and it parses back
        again = SyncIndex.parse(index.serialize())
        self.assertEqual(again.entries["aardvark.md"].sha256, digest(2))

    def test_parse_rejects_missing_header_fields(self):
        with self.assertRaises(ShareIndexError):
            SyncIndex.parse("share=notes\nroot=/notes\n\npath=x sha256=" + digest(1) + " mtime=0 size=0 ver=a:1 deleted=0\n")

    def test_parse_rejects_duplicate_paths(self):
        line = "path=x.md sha256=" + digest(1) + " mtime=0 size=0 ver=a:1 deleted=0\n"
        text = "share=s\nroot=/s\nnode=a\n\n" + line + line
        with self.assertRaises(ShareIndexError):
            SyncIndex.parse(text)

    def test_parse_rejects_missing_blank_line(self):
        with self.assertRaises(ShareIndexError):
            SyncIndex.parse("share=notes\nroot=/notes\nnode=a\n")

    def test_bump_entry_increments_own_counter_only(self):
        index = SyncIndex.parse(SAMPLE)
        entry = index.bump_entry("gear/anchor-watch.md", sha256=digest(3), mtime=2, size=5)
        self.assertEqual(entry.ver, {"tdeck": 13, "lilleoe": 8})
        self.assertFalse(entry.deleted)

    def test_bump_entry_creates_version_vector(self):
        index = SyncIndex.parse(SAMPLE)
        entry = index.bump_entry("new.md", sha256=digest(4), mtime=3, size=7)
        self.assertEqual(entry.ver, {"tdeck": 1})

    def test_tombstone_bump_and_prune(self):
        index = SyncIndex.parse(SAMPLE)
        tombstone = index.bump_entry(
            "gear/anchor-watch.md", sha256="", mtime=1795679500, size=0, deleted=True
        )
        self.assertTrue(tombstone.deleted)
        self.assertEqual(tombstone.ver, {"tdeck": 13, "lilleoe": 8})
        # within the 42-day horizon the tombstone survives
        self.assertEqual(index.prune_tombstones(1795679500 + 100), [])
        # past the horizon it is garbage collected
        expired = index.prune_tombstones(1795679500 + DELETION_HORIZON_SECONDS + 1)
        self.assertEqual(expired, ["gear/anchor-watch.md"])
        self.assertNotIn("gear/anchor-watch.md", index.entries)

    def test_default_ignore_patterns(self):
        index = SyncIndex(share="notes", root="/notes", node="tdeck")
        self.assertEqual(index.ignore, DEFAULT_IGNORE)


if __name__ == "__main__":
    unittest.main()
