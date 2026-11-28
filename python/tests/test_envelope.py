import hashlib
import unittest

from rrcp import Envelope, EnvelopeError, parse


def make_fields(**overrides):
    fields = {
        "v": "1",
        "id": "019a4f12",
        "grade": "G",
        "src": "4d12e890aabbccdd1122334455667788",
        "dst": "8f3a1c9b2e4d7011aabbccddeeff0011",
        "created": "1795679520",
        "ttl": "3628800",
        "cmd": "sync-delta",
        "cap": "dGFrZS1vdmVyLXJldGljdWx1bQ",
    }
    fields.update(overrides)
    return fields


class EnvelopeRoundtripTests(unittest.TestCase):
    def test_roundtrip_with_binary_payload(self):
        envelope = Envelope(make_fields(), b"\x00\x01binary notes delta\xff")
        parsed = parse(envelope.serialize())
        self.assertEqual(parsed.fields, make_fields(sha256=envelope.sha256()))
        self.assertEqual(parsed.payload, envelope.payload)
        self.assertEqual(parsed.sha256(), envelope.sha256())

    def test_empty_payload_omits_sha256(self):
        wire = Envelope(make_fields()).serialize()
        self.assertNotIn(b"sha256=", wire)
        parsed = parse(wire)
        self.assertEqual(parsed.payload, b"")
        self.assertEqual(parsed.sha256(), "")

    def test_wire_is_header_blank_line_payload(self):
        envelope = Envelope(make_fields(), b"payload")
        wire = envelope.serialize()
        header, _, payload = wire.partition(b"\n\n")
        self.assertTrue(header.startswith(b"v=1\nid=019a4f12\ngrade=G\n"))
        self.assertTrue(header.endswith(b"cap=" + make_fields()["cap"].encode()))
        self.assertEqual(payload, b"payload")

    def test_extras_preserved_after_known_fields(self):
        wire = Envelope(make_fields(), extras={"x-custom": "1"}).serialize()
        self.assertIn(b"x-custom=1\n\n", wire)
        parsed = parse(wire)
        self.assertEqual(parsed.extras, {"x-custom": "1"})

    def test_args_value_with_equals_signs_roundtrips(self):
        fields = make_fields(args="share=notes base_seq=41 new_seq=42")
        parsed = parse(Envelope(fields).serialize())
        self.assertEqual(parsed.fields["args"], fields["args"])

    def test_flags_roundtrip(self):
        fields = make_fields(flags="custody,report-del")
        parsed = parse(Envelope(fields).serialize())
        self.assertEqual(parsed.flags, ("custody", "report-del"))
        self.assertTrue(parsed.has_flag("custody"))
        self.assertFalse(parsed.has_flag("report-deliv"))


class EnvelopeValidationTests(unittest.TestCase):
    def test_missing_required_field_rejected(self):
        for key in ("v", "id", "grade", "src", "dst", "created", "ttl", "cmd", "cap"):
            fields = make_fields()
            del fields[key]
            with self.assertRaises(EnvelopeError):
                parse(Envelope(fields).serialize())

    def test_unsupported_version_rejected(self):
        with self.assertRaises(EnvelopeError):
            parse(Envelope(make_fields(v="2")).serialize())

    def test_invalid_grade_rejected(self):
        # ASCII code points between 9 and A are not valid grades.
        with self.assertRaises(EnvelopeError):
            parse(Envelope(make_fields(grade=":")).serialize())

    def test_malformed_identifiers_rejected(self):
        with self.assertRaises(EnvelopeError):
            parse(Envelope(make_fields(id="nothex!")).serialize())
        with self.assertRaises(EnvelopeError):
            parse(Envelope(make_fields(src="4d12")).serialize())
        with self.assertRaises(EnvelopeError):
            parse(Envelope(make_fields(dst="8F3A1C9B2E4D7011AABBCCDDEEFF0011")).serialize())

    def test_malformed_cmd_rejected(self):
        # command names are lowercase hyphenated tokens: anything else
        # (spaces, slashes, uppercase) is malformed outright, which keeps
        # handler allowlists unambiguous and audit-log fields space-free
        for cmd in ("rm -rf", "../escape", "sync_delta", "Sync-Delta", ""):
            with self.assertRaises(EnvelopeError):
                parse(Envelope(make_fields(cmd=cmd)).serialize())
        parse(Envelope(make_fields(cmd="rrcp-ccs")).serialize())

    def test_non_numeric_timestamps_rejected(self):
        with self.assertRaises(EnvelopeError):
            parse(Envelope(make_fields(created="yesterday")).serialize())
        with self.assertRaises(EnvelopeError):
            parse(Envelope(make_fields(ttl="-1")).serialize())

    def test_created_bounded_to_filename_range(self):
        # §2.1 spool filenames carry the timestamp as 8 hex chars; the
        # header itself is decimal, so the bound is 4294967295
        with self.assertRaises(EnvelopeError):
            parse(Envelope(make_fields(created=str(0x100000000))).serialize())
        parse(Envelope(make_fields(created=str(0xFFFFFFFF))).serialize())

    def test_unknown_flag_rejected(self):
        with self.assertRaises(EnvelopeError):
            parse(Envelope(make_fields(flags="custody,bogus")).serialize())

    def test_missing_stray_or_bad_sha256_rejected(self):
        envelope = Envelope(make_fields(), b"payload")
        wire = envelope.serialize()
        with self.assertRaises(EnvelopeError):
            parse(wire.replace(b"sha256=", b"xsha256="))
        with self.assertRaises(EnvelopeError):
            parse(wire.replace(envelope.sha256().encode(), b"0" * 64))
        # a stray sha256 on an empty payload cannot come out of serialize()
        # (the payload is authoritative), so craft it directly
        empty_wire = Envelope(make_fields()).serialize()
        with self.assertRaises(EnvelopeError):
            parse(empty_wire.replace(b"\n\n", b"\nsha256=" + b"0" * 64 + b"\n\n"))

    def test_tampered_payload_rejected(self):
        wire = Envelope(make_fields(), b"payload").serialize()
        with self.assertRaises(EnvelopeError):
            parse(wire[:-1] + bytes([wire[-1] ^ 0xFF]))

    def test_non_ascii_header_value_rejected(self):
        with self.assertRaises(EnvelopeError):
            Envelope(make_fields(args="share=noterlägg")).serialize()

    def test_non_ascii_header_bytes_rejected(self):
        with self.assertRaises(EnvelopeError):
            parse(b"v=1\n\xff\xfe\n\npayload")

    def test_malformed_header_line_rejected(self):
        with self.assertRaises(EnvelopeError):
            parse(b"v=1\ngarbage line\n\n")

    def test_string_input_rejected(self):
        with self.assertRaises(EnvelopeError):
            parse("v=1\n\n")


class EnvelopeBehaviourTests(unittest.TestCase):
    def test_filename_follows_spool_convention(self):
        envelope = Envelope(make_fields())
        self.assertEqual(envelope.filename, f"G-{1795679520:08x}-019a4f12.rrcp")

    def test_expired_checks_created_plus_ttl(self):
        envelope = Envelope(make_fields())
        self.assertFalse(envelope.expired(1795679520 + 3628800))
        self.assertTrue(envelope.expired(1795679520 + 3628801))

    def test_spec_example_header_parses(self):
        payload = b"\x00\x01delta"
        digest = hashlib.sha256(payload).hexdigest()
        wire = (
            b"v=1\n"
            b"id=019a4f12\n"
            b"grade=G\n"
            b"src=4d12e890aabbccdd1122334455667788\n"
            b"dst=8f3a1c9b2e4d7011aabbccddeeff0011\n"
            b"created=1795679520\n"
            b"ttl=3628800\n"
            b"flags=custody,report-del\n"
            b"cmd=sync-delta\n"
            b"args=share=notes base_seq=41 new_seq=42\n"
            b"sha256=" + digest.encode() + b"\n"
            b"cap=c2VjcmV0\n"
            b"\n" + payload
        )
        parsed = parse(wire)
        self.assertEqual(parsed.grade, "G")
        self.assertEqual(parsed.cmd, "sync-delta")
        self.assertEqual(parsed.created, 1795679520)
        self.assertEqual(parsed.ttl, 3628800)
        self.assertEqual(parsed.flags, ("custody", "report-del"))
        self.assertEqual(parsed.extras, {})


if __name__ == "__main__":
    unittest.main()
