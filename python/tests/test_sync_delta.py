import io
import unittest

from rrcp.sync.delta import (
    DeltaError,
    DeltaReader,
    DeltaWriter,
    build_delta,
    iter_delta,
    validate_rel_path,
)


def delta_bytes(path, data, mtime=100, ver=None):
    writer = DeltaWriter()
    writer.add_file(path, data, mtime=mtime, ver=ver or {"a": 1})
    return writer.getvalue()


class DeltaWriterTests(unittest.TestCase):
    def test_exact_byte_framing(self):
        writer = DeltaWriter()
        writer.add_file("gear/anchor-watch.md", b"0123456789abcdef", mtime=1795679000, ver={"tdeck": 12})
        writer.add_deletion("old-draft.md", mtime=1795679500, ver={"tdeck": 14})
        wire = writer.getvalue()
        header, _, rest = wire.partition(b"\n")
        self.assertTrue(header.startswith(b"#! rncp-file 16 path=gear/anchor-watch.md sha256="))
        self.assertTrue(header.endswith(b" mtime=1795679000 ver=tdeck:12"))
        self.assertEqual(rest[:16], b"0123456789abcdef")
        self.assertTrue(rest[16:].startswith(b"#! rncp-del path=old-draft.md"))

    def test_writer_rejects_unsafe_paths(self):
        writer = DeltaWriter()
        for path in ("/abs.md", "../up.md", "mid/../dle.md", "", "a\nb.md", "win\\path.md"):
            with self.assertRaises(DeltaError):
                writer.add_file(path, b"x", mtime=0, ver={"a": 1})
            with self.assertRaises(DeltaError):
                writer.add_deletion(path, mtime=0, ver={"a": 1})

    def test_spaces_and_unicode_roundtrip(self):
        # real-world note names: Obsidian titles commonly contain spaces,
        # unicode, and quotes-adjacent characters (backslashes are not
        # syncable: they are separators on Windows peers)
        writer = DeltaWriter()
        paths = (
            "My Notes/2026-11-28 Log.md",
            "notes/Zettelkästen ✓.md",
            'weird "quoted".md',
        )
        for i, path in enumerate(paths):
            writer.add_file(path, f"content {i}".encode(), mtime=i, ver={"a": i + 1})
        writer.add_deletion("old draft final.md", mtime=9, ver={"a": 9})
        events = list(iter_delta(writer.getvalue()))
        self.assertEqual([event["path"] for event in events], list(paths) + ["old draft final.md"])
        self.assertEqual(events[0]["data"], b"content 0")
        self.assertEqual(events[1]["data"], b"content 1")

    def test_content_containing_directive_lines_stays_framed(self):
        # raw binary content that itself looks like a delta header must not
        # confuse the reader: framing is by declared length, not scanning
        tricky = b"#! rncp-del path=fake.md mtime=0 ver=a:9\nnot a header\n"
        wire = delta_bytes("tricky.md", tricky)
        events = list(iter_delta(wire))
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["data"], tricky)


class DeltaReaderTests(unittest.TestCase):
    def test_roundtrip_files_and_deletions(self):
        writer = DeltaWriter()
        writer.add_file("a.md", b"alpha", mtime=1, ver={"tdeck": 1})
        writer.add_file("b/c.md", b"\x00\x01binary\xff", mtime=2, ver={"tdeck": 2, "oe": 5})
        writer.add_deletion("gone.md", mtime=3, ver={"tdeck": 3})
        events = list(iter_delta(writer.getvalue()))
        self.assertEqual(len(events), 3)
        self.assertEqual(events[0]["path"], "a.md")
        self.assertEqual(events[0]["data"], b"alpha")
        self.assertEqual(events[0]["ver"], {"tdeck": 1})
        self.assertEqual(events[1]["data"], b"\x00\x01binary\xff")
        self.assertEqual(events[1]["ver"], {"tdeck": 2, "oe": 5})
        self.assertEqual(events[2]["type"], "deletion")
        self.assertEqual(events[2]["path"], "gone.md")
        self.assertNotIn("data", events[2])

    def test_empty_delta_yields_no_events(self):
        self.assertEqual(list(iter_delta(b"")), [])

    def test_sha256_mismatch_rejected(self):
        wire = delta_bytes("a.md", b"alpha").replace(b"sha256=", b"sha256=")
        # corrupt the digest without changing the length: flip the digest's
        # last hex digit
        idx = wire.index(b"sha256=") + len("sha256=")
        wire = wire[: idx + 63] + bytes([wire[idx + 63] ^ 0x01]) + wire[idx + 64 :]
        with self.assertRaises(DeltaError):
            list(iter_delta(wire))

    def test_truncated_payload_rejected(self):
        wire = delta_bytes("a.md", b"alpha")
        with self.assertRaises(DeltaError):
            list(iter_delta(wire[:-1]))

    def test_unknown_directive_rejected(self):
        with self.assertRaises(DeltaError):
            list(iter_delta(b"#! rncp-evil path=x.md mtime=0 ver=a:1\n"))

    def test_missing_length_rejected(self):
        with self.assertRaises(DeltaError):
            list(iter_delta(b"#! rncp-file path=x.md sha256=" + b"0" * 64 + b" mtime=0 ver=a:1\n"))

    def test_missing_fields_rejected(self):
        with self.assertRaises(DeltaError):
            list(iter_delta(b"#! rncp-file 5 path=x.md mtime=0 ver=a:1\nalpha"))
        with self.assertRaises(DeltaError):
            list(iter_delta(b"#! rncp-del path=x.md ver=a:1\n"))

    def test_malformed_mtime_rejected(self):
        # a non-numeric mtime must be a clean DeltaError, not a bare
        # ValueError mid-stream — and never a NaN that would corrupt the
        # persisted share index on the JS side
        import hashlib

        digest = hashlib.sha256(b"x").hexdigest()
        header = b"#! rncp-file 1 path=x.md sha256=" + digest.encode() + b" mtime=-1 ver=a:1\n"
        with self.assertRaises(DeltaError):
            list(iter_delta(header + b"x"))
        with self.assertRaises(DeltaError):
            list(iter_delta(b"#! rncp-del path=x.md mtime=1.5 ver=a:1\n"))

    def test_duplicate_field_rejected(self):
        header = b"#! rncp-file 5 path=x.md path=y.md sha256=" + b"0" * 64 + b" mtime=0 ver=a:1\n"
        with self.assertRaises(DeltaError):
            list(iter_delta(header + b"alpha"))

    def test_unsafe_path_in_stream_rejected(self):
        import hashlib

        digest = hashlib.sha256(b"x").hexdigest()
        header = b"#! rncp-file 1 path=../up.md sha256=" + digest.encode() + b" mtime=0 ver=a:1\n"
        with self.assertRaises(DeltaError):
            list(iter_delta(header + b"x"))

    def test_reader_is_single_pass_streaming(self):
        wire = delta_bytes("a.md", b"alpha")
        reader = DeltaReader(io.BytesIO(wire))
        event = next(reader.events())
        self.assertEqual(event["data"], b"alpha")
        # stream is consumed exactly to the end of the payload
        self.assertEqual(reader._stream.read(), b"")


class BuildDeltaHelperTests(unittest.TestCase):
    def test_build_delta_matches_writer(self):
        stream = build_delta(
            (
                {"type": "file", "path": "a.md", "data": b"alpha", "mtime": 1, "ver": {"a": 1}},
                {"type": "deletion", "path": "b.md", "mtime": 2, "ver": {"a": 2}},
            )
        )
        writer = DeltaWriter()
        writer.add_file("a.md", b"alpha", mtime=1, ver={"a": 1})
        writer.add_deletion("b.md", mtime=2, ver={"a": 2})
        self.assertEqual(stream, writer.getvalue())

    def test_validate_rel_path(self):
        validate_rel_path("gear/anchor-watch.md")
        validate_rel_path("My Notes/spacey name.md")  # spaces are legal now
        for path in ("/abs", "..", "a/../b", "a//b", "a\nb", "a\\b", "a\\../b"):
            with self.assertRaises(DeltaError):
                validate_rel_path(path)


if __name__ == "__main__":
    unittest.main()
