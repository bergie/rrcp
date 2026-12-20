/*
 * Envelope wire format — SPEC.md §3. Mirrors the canonical Python
 * tests/test_envelope.py: round trips, validation, integrity, filename
 * convention, and the committed parity fixture.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "unity.h"

#include "TestUtil.h"

using Rrcp::Envelope;
using Rrcp::parseEnvelope;

void setUp(void) {}
void tearDown(void) {}

static Envelope makeEnvelope(Rrcp::Bytes payload) {
	auto fields = RrcpTest::baseFields();
	return Envelope(fields, std::move(payload));
}

static void test_round_trip_minimal(void) {
	Envelope envelope = makeEnvelope(Rrcp::Bytes());
	Rrcp::Bytes wire = envelope.serialize();
	Envelope parsed = parseEnvelope(wire);
	TEST_ASSERT_EQUAL_STRING("019a4f12", parsed.id().c_str());
	TEST_ASSERT_EQUAL_STRING("G", parsed.grade().c_str());
	TEST_ASSERT_EQUAL_STRING("sync-delta", parsed.cmd().c_str());
	TEST_ASSERT_EQUAL_UINT32(1795679520, parsed.created());
	TEST_ASSERT_EQUAL_UINT32(3628800, parsed.ttl());
	TEST_ASSERT_EQUAL_UINT32(0, parsed.payload.size());
	// 0-byte payloads carry no sha256 field (§3.1).
	TEST_ASSERT_EQUAL_STRING("", parsed.sha256Hex().c_str());
}

static void test_round_trip_with_payload(void) {
	Rrcp::Bytes payload = { 0x00, 0x01, 0x02, 0xff };
	Envelope envelope = makeEnvelope(payload);
	Envelope parsed = parseEnvelope(envelope.serialize());
	TEST_ASSERT_EQUAL_MEMORY(payload.data(), parsed.payload.data(), payload.size());
	TEST_ASSERT_EQUAL_STRING(parsed.sha256Hex().c_str(), envelope.sha256Hex().c_str());
}

static void test_header_field_order_canonical(void) {
	Rrcp::Bytes wire = makeEnvelope(Rrcp::Bytes()).serialize();
	std::string header((const char*)wire.data(), (const char*)wire.data() + wire.size());
	// The blank separator line is the header terminator.
	size_t sep = header.find("\n\n");
	header = header.substr(0, sep);
	TEST_ASSERT_EQUAL_STRING(
		"v=1\n"
		"id=019a4f12\n"
		"grade=G\n"
		"src=4d12e890aabbccdd1122334455667788\n"
		"dst=8f3a1c9b2e4d7011aabbccddeeff0011\n"
		"created=1795679520\n"
		"ttl=3628800\n"
		"cmd=sync-delta\n"
		"cap=dGVzdA",
		header.c_str()
	);
}

static void test_missing_required_field(void) {
	for (const char* key : { "id", "grade", "src", "dst", "created", "ttl", "cmd", "cap" }) {
		auto fields = RrcpTest::baseFields();
		fields.erase(key);
		Envelope envelope(fields, Rrcp::Bytes());
		TEST_ASSERT_THROW_RRCP(parseEnvelope(envelope.serialize()));
	}
}

static void test_unsupported_version(void) {
	auto fields = RrcpTest::baseFields();
	fields["v"] = "2";
	Envelope envelope(fields, Rrcp::Bytes());
	TEST_ASSERT_THROW_RRCP(parseEnvelope(envelope.serialize()));
}

static void test_invalid_grade(void) {
	auto fields = RrcpTest::baseFields();
	fields["grade"] = "!";
	Envelope envelope(fields, Rrcp::Bytes());
	TEST_ASSERT_THROW_RRCP(parseEnvelope(envelope.serialize()));
}

static void test_malformed_cmd_charset(void) {
	// §3.1 security fix: cmd values are lowercase hyphenated tokens.
	for (const char* bad : { "Sync-Delta", "sync delta", "sync_delta", "sync/delta" }) {
		auto fields = RrcpTest::baseFields();
		fields["cmd"] = bad;
		Envelope envelope(fields, Rrcp::Bytes());
		TEST_ASSERT_THROW_RRCP(parseEnvelope(envelope.serialize()));
	}
}

static void test_malformed_ids_and_hashes(void) {
	auto fields = RrcpTest::baseFields();
	fields["id"] = "XYZ";
	Envelope envelope(fields, Rrcp::Bytes());
	TEST_ASSERT_THROW_RRCP(parseEnvelope(envelope.serialize()));

	fields = RrcpTest::baseFields();
	fields["src"] = "4d12e890aabbccdd11223344556677";  // 30 hex
	Envelope short_src(fields, Rrcp::Bytes());
	TEST_ASSERT_THROW_RRCP(parseEnvelope(short_src.serialize()));
}

static void test_sha256_mismatch_rejected(void) {
	Envelope envelope = makeEnvelope(Rrcp::Bytes{ 1, 2, 3 });
	Rrcp::Bytes wire = envelope.serialize();
	// Corrupt the payload after the separator without updating sha256.
	wire.back() ^= 0xff;
	TEST_ASSERT_THROW_RRCP(parseEnvelope(wire));
}

static void test_sha256_required_for_payload(void) {
	auto fields = RrcpTest::baseFields();
	Envelope envelope(fields, Rrcp::Bytes{ 1, 2, 3 });
	Rrcp::Bytes wire = envelope.serialize();
	// Strip the sha256 line.
	std::string text((const char*)wire.data(), (const char*)wire.data() + wire.size());
	size_t sha_line = text.find("sha256=");
	size_t line_end = text.find('\n', sha_line);
	text.erase(sha_line, line_end - sha_line + 1);
	Rrcp::Bytes stripped(text.begin(), text.end());
	TEST_ASSERT_THROW_RRCP(parseEnvelope(stripped));
}

static void test_sha256_present_but_empty_payload(void) {
	// serialize() legitimately drops sha256 for empty payloads, so build
	// the raw wire directly (Python raises "sha256 present but payload is
	// empty" for this case).
	auto fields = RrcpTest::baseFields();
	std::string wire;
	for (const auto& entry : fields) {
		wire += entry.first + "=" + entry.second + "\n";
	}
	wire += "sha256=" + std::string(64, 'a') + "\n\n";
	TEST_ASSERT_THROW_RRCP(parseEnvelope(RrcpTest::bytesOf(wire)));
}

static void test_unknown_flag_rejected(void) {
	auto fields = RrcpTest::baseFields();
	fields["flags"] = "custody,nuclear";
	Envelope envelope(fields, Rrcp::Bytes());
	TEST_ASSERT_THROW_RRCP(parseEnvelope(envelope.serialize()));
}

static void test_known_flags_parse(void) {
	auto fields = RrcpTest::baseFields();
	fields["flags"] = "custody,report-del";
	Envelope envelope(fields, Rrcp::Bytes());
	TEST_ASSERT_TRUE(envelope.hasFlag("custody"));
	TEST_ASSERT_TRUE(envelope.hasFlag("report-del"));
	TEST_ASSERT_FALSE(envelope.hasFlag("report-deliv"));
	TEST_ASSERT_EQUAL_UINT32(2, envelope.flags().size());
}

static void test_expired(void) {
	Envelope envelope = makeEnvelope(Rrcp::Bytes());
	// created=1795679520, ttl=3628800.
	TEST_ASSERT_FALSE(envelope.expired(1795679520 + 3628800));
	TEST_ASSERT_TRUE(envelope.expired(1795679520 + 3628800 + 1));
}

static void test_filename_convention(void) {
	// §2.1: <grade>-<unix_ts_hex8>-<id8>.rrcp
	Envelope envelope = makeEnvelope(Rrcp::Bytes());
	TEST_ASSERT_EQUAL_STRING("G-6b07e520-019a4f12.rrcp", envelope.filename().c_str());
}

static void test_created_beyond_8_hex_rejected(void) {
	auto fields = RrcpTest::baseFields();
	fields["created"] = "99999999999";  // > 0xFFFFFFFF
	Envelope envelope(fields, Rrcp::Bytes());
	TEST_ASSERT_THROW_RRCP(parseEnvelope(envelope.serialize()));
}

static void test_ingest_bound(void) {
	// The §8 hostile-input guard lives with Spool::receive; the constant
	// matches the canonical 16 MiB.
	TEST_ASSERT_EQUAL_UINT32(16 * 1024 * 1024, Rrcp::MAX_ENVELOPE_BYTES);
}

static void test_fixture_round_trip(void) {
	// The committed parity fixture: a §3 envelope with a deterministic
	// Dacar cap token, generated by the canonical Python implementation.
	Rrcp::Bytes fixture = RrcpTest::readFixture("envelope-delta.rrcp");
	Envelope parsed = parseEnvelope(fixture);

	TEST_ASSERT_EQUAL_STRING("019a4f12", parsed.id().c_str());
	TEST_ASSERT_EQUAL_STRING("G", parsed.grade().c_str());
	TEST_ASSERT_EQUAL_STRING("sync-delta", parsed.cmd().c_str());
	TEST_ASSERT_EQUAL_STRING("custody,report-del", parsed.fields["flags"].c_str());
	TEST_ASSERT_EQUAL_STRING("share=notes base_seq=41 new_seq=42", parsed.fields["args"].c_str());
	Rrcp::Bytes expected_payload = { 0x00, 0x01, 'm', 'a', 'n', 'i', 'f', 'e', 's', 't', ' ',
		'p', 'a', 'y', 'l', 'o', 'a', 'd', ' ', 'b', 'y', 't', 'e', 's', 0xff, 0x00, 't', 'a', 'i', 'l' };
	TEST_ASSERT_EQUAL_UINT32(expected_payload.size(), parsed.payload.size());
	TEST_ASSERT_EQUAL_MEMORY(expected_payload.data(), parsed.payload.data(), expected_payload.size());

	// Serialize must reproduce the fixture bytes byte-for-byte.
	Rrcp::Bytes wire = parsed.serialize();
	TEST_ASSERT_EQUAL_UINT32(fixture.size(), wire.size());
	TEST_ASSERT_EQUAL_MEMORY(fixture.data(), wire.data(), fixture.size());
}

int main(void) {
	UNITY_BEGIN();
	RUN_TEST(test_round_trip_minimal);
	RUN_TEST(test_round_trip_with_payload);
	RUN_TEST(test_header_field_order_canonical);
	RUN_TEST(test_missing_required_field);
	RUN_TEST(test_unsupported_version);
	RUN_TEST(test_invalid_grade);
	RUN_TEST(test_malformed_cmd_charset);
	RUN_TEST(test_malformed_ids_and_hashes);
	RUN_TEST(test_sha256_mismatch_rejected);
	RUN_TEST(test_sha256_required_for_payload);
	RUN_TEST(test_sha256_present_but_empty_payload);
	RUN_TEST(test_unknown_flag_rejected);
	RUN_TEST(test_known_flags_parse);
	RUN_TEST(test_expired);
	RUN_TEST(test_filename_convention);
	RUN_TEST(test_created_beyond_8_hex_rejected);
	RUN_TEST(test_ingest_bound);
	RUN_TEST(test_fixture_round_trip);
	return UNITY_END();
}
