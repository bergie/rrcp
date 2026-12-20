/*
 * sync-delta packed batch codec — SPEC.md §6.2. Mirrors the canonical
 * Python tests/test_sync_delta.py plus the committed parity fixture.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "unity.h"

#include "TestUtil.h"

using Rrcp::DeltaEvent;
using Rrcp::DeltaReader;
using Rrcp::DeltaWriter;

void setUp(void) {}
void tearDown(void) {}

static std::map<std::string, uint32_t> ver(std::map<std::string, uint32_t> pairs) {
	return pairs;
}

static void test_writer_reader_round_trip(void) {
	DeltaWriter writer;
	Rrcp::Bytes payload = { 0x00, 0x01, 0x02, 0xff, 0xfe };
	writer.addFile("gear/anchor-watch.md", payload, 1795679000, ver({{"tdeck", 12}}));
	writer.addDeletion("old-draft.md", 1795679500, ver({{"tdeck", 14}}));

	DeltaReader reader(writer.bytes());
	DeltaEvent event;

	TEST_ASSERT_TRUE(reader.next(event));
	TEST_ASSERT_EQUAL_INT((int)DeltaEvent::Type::File, (int)event.type);
	TEST_ASSERT_EQUAL_STRING("gear/anchor-watch.md", event.path.c_str());
	TEST_ASSERT_EQUAL_UINT32(1795679000, event.mtime);
	TEST_ASSERT_EQUAL_UINT32(12, event.ver.at("tdeck"));
	TEST_ASSERT_EQUAL_UINT32(payload.size(), event.data.size());
	TEST_ASSERT_EQUAL_MEMORY(payload.data(), event.data.data(), payload.size());
	TEST_ASSERT_EQUAL_STRING(Rrcp::sha256_hex(payload).c_str(), event.sha256.c_str());

	TEST_ASSERT_TRUE(reader.next(event));
	TEST_ASSERT_EQUAL_INT((int)DeltaEvent::Type::Deletion, (int)event.type);
	TEST_ASSERT_EQUAL_STRING("old-draft.md", event.path.c_str());
	TEST_ASSERT_EQUAL_UINT32(1795679500, event.mtime);

	TEST_ASSERT_FALSE(reader.next(event));
}

static void test_payload_may_contain_framing_bytes(void) {
	// A file whose payload embeds a fake directive line must not confuse
	// the reader: framing is exact byte length, not content sniffing (§6.2).
	DeltaWriter writer;
	Rrcp::Bytes payload = RrcpTest::bytesOf("#! rncp-del path=fake.md mtime=0 ver=x:0\n");
	payload.push_back(0x00);
	writer.addFile("tricky.md", payload, 100, ver({{"tdeck", 1}}));

	DeltaReader reader(writer.bytes());
	DeltaEvent event;
	TEST_ASSERT_TRUE(reader.next(event));
	TEST_ASSERT_EQUAL_INT((int)DeltaEvent::Type::File, (int)event.type);
	TEST_ASSERT_EQUAL_STRING("tricky.md", event.path.c_str());
	TEST_ASSERT_EQUAL_UINT32(payload.size(), event.data.size());
	TEST_ASSERT_FALSE(reader.next(event));
}

static void test_quoted_paths_round_trip(void) {
	DeltaWriter writer;
	Rrcp::Bytes payload = RrcpTest::bytesOf("Käyttöä.\n");
	writer.addFile("My Notes/Zettelkästen ✓.md", payload, 1795679500, ver({{"tdeck", 1}}));

	DeltaReader reader(writer.bytes());
	DeltaEvent event;
	TEST_ASSERT_TRUE(reader.next(event));
	TEST_ASSERT_EQUAL_STRING("My Notes/Zettelkästen ✓.md", event.path.c_str());
	TEST_ASSERT_EQUAL_MEMORY(payload.data(), event.data.data(), payload.size());
}

static void test_path_traversal_rejected(void) {
	// §8 guards, writer side.
	DeltaWriter writer;
	Rrcp::Bytes payload = { 0x01 };
	TEST_ASSERT_THROW_RRCP(writer.addFile("/abs.md", payload, 0, ver({{"n", 1}})));
	TEST_ASSERT_THROW_RRCP(writer.addFile("../up.md", payload, 0, ver({{"n", 1}})));
	TEST_ASSERT_THROW_RRCP(writer.addFile("a//b.md", payload, 0, ver({{"n", 1}})));
	TEST_ASSERT_THROW_RRCP(writer.addFile("a/./b.md", payload, 0, ver({{"n", 1}})));
	TEST_ASSERT_THROW_RRCP(writer.addFile("a\\..\\..\\b", payload, 0, ver({{"n", 1}})));
	TEST_ASSERT_THROW_RRCP(writer.addFile("a\nb", payload, 0, ver({{"n", 1}})));
	TEST_ASSERT_THROW_RRCP(writer.addDeletion("/abs.md", 0, ver({{"n", 1}})));
}

static void test_truncated_payload_rejected(void) {
	DeltaWriter writer;
	Rrcp::Bytes payload = { 1, 2, 3, 4, 5 };
	writer.addFile("gone.md", payload, 0, ver({{"n", 1}}));
	Rrcp::Bytes wire = writer.bytes();
	wire.pop_back();  // drop one payload byte
	DeltaReader reader(wire);
	DeltaEvent event;
	TEST_ASSERT_THROW_RRCP(reader.next(event));
}

static void test_digest_mismatch_rejected(void) {
	DeltaWriter writer;
	Rrcp::Bytes payload = { 1, 2, 3 };
	writer.addFile("tampered.md", payload, 0, ver({{"n", 1}}));
	Rrcp::Bytes wire = writer.bytes();
	wire.back() ^= 0xff;  // corrupt the last payload byte
	DeltaReader reader(wire);
	DeltaEvent event;
	TEST_ASSERT_THROW_RRCP(reader.next(event));
}

static void test_unknown_directive_rejected(void) {
	Rrcp::Bytes wire = RrcpTest::bytesOf("#! rncp-evil path=x.md\n");
	DeltaReader reader(wire);
	DeltaEvent event;
	TEST_ASSERT_THROW_RRCP(reader.next(event));
}

static void test_unterminated_header_rejected(void) {
	Rrcp::Bytes wire = RrcpTest::bytesOf("#! rncp-del path=x.md mtime=0 ver=n:1");
	DeltaReader reader(wire);
	DeltaEvent event;
	TEST_ASSERT_THROW_RRCP(reader.next(event));
}

static void test_empty_lines_skipped(void) {
	Rrcp::Bytes wire = RrcpTest::bytesOf("\n#! rncp-del path=x.md mtime=0 ver=n:1\n");
	DeltaReader reader(wire);
	DeltaEvent event;
	TEST_ASSERT_TRUE(reader.next(event));
	TEST_ASSERT_EQUAL_STRING("x.md", event.path.c_str());
	TEST_ASSERT_FALSE(reader.next(event));
}

static void test_missing_header_fields_rejected(void) {
	Rrcp::Bytes no_sha = RrcpTest::bytesOf("#! rncp-file 2 path=a.md mtime=0 ver=n:1\nxx");
	DeltaReader reader(no_sha);
	DeltaEvent event;
	TEST_ASSERT_THROW_RRCP(reader.next(event));

	Rrcp::Bytes no_ver = RrcpTest::bytesOf("#! rncp-del path=a.md mtime=0\n");
	DeltaReader reader2(no_ver);
	TEST_ASSERT_THROW_RRCP(reader2.next(event));
}

static void test_fixture_byte_parity(void) {
	// The Python-generated delta fixture (two files — one with tricky
	// binary content — plus a tombstone) must parse identically here.
	Rrcp::Bytes fixture = RrcpTest::readFixture("sync-delta.bin");

	// The first file's payload embeds a whole fake directive line, so its
	// size exceeds the visible header length — framing must handle it.
	Rrcp::Bytes expected_first = RrcpTest::bytesOf("# Anchor watch\n\n");
	for (int i = 0; i < 256; i++) {
		expected_first.push_back((uint8_t)i);
	}
	Rrcp::Bytes fake_tail = RrcpTest::bytesOf("\n#! rncp-del path=fake.md mtime=0 ver=x:0\n");
	expected_first.insert(expected_first.end(), fake_tail.begin(), fake_tail.end());

	DeltaReader reader(fixture);
	DeltaEvent event;

	TEST_ASSERT_TRUE(reader.next(event));
	TEST_ASSERT_EQUAL_INT((int)DeltaEvent::Type::File, (int)event.type);
	TEST_ASSERT_EQUAL_STRING("gear/anchor-watch.md", event.path.c_str());
	TEST_ASSERT_EQUAL_UINT32(expected_first.size(), event.data.size());
	TEST_ASSERT_EQUAL_MEMORY(expected_first.data(), event.data.data(), expected_first.size());

	TEST_ASSERT_TRUE(reader.next(event));
	TEST_ASSERT_EQUAL_INT((int)DeltaEvent::Type::File, (int)event.type);
	TEST_ASSERT_EQUAL_STRING("logbook/2026-11-26.md", event.path.c_str());
	Rrcp::Bytes expected_second = RrcpTest::bytesOf("Made way to Lill\xd6\xe9 under double-reefed main.\n");
	TEST_ASSERT_EQUAL_UINT32(expected_second.size(), event.data.size());
	TEST_ASSERT_EQUAL_MEMORY(expected_second.data(), event.data.data(), expected_second.size());

	TEST_ASSERT_TRUE(reader.next(event));
	TEST_ASSERT_EQUAL_INT((int)DeltaEvent::Type::File, (int)event.type);
	TEST_ASSERT_EQUAL_STRING("My Notes/Zettelkästen ✓.md", event.path.c_str());
	TEST_ASSERT_EQUAL_UINT32(12, event.data.size());

	TEST_ASSERT_TRUE(reader.next(event));
	TEST_ASSERT_EQUAL_INT((int)DeltaEvent::Type::Deletion, (int)event.type);
	TEST_ASSERT_EQUAL_STRING("old draft final.md", event.path.c_str());
	TEST_ASSERT_EQUAL_UINT32(15, event.ver.at("tdeck"));
	TEST_ASSERT_EQUAL_UINT32(8, event.ver.at("lilleoe"));

	TEST_ASSERT_FALSE(reader.next(event));

	// Rebuilding a stream from the parsed events must be byte-identical —
	// the writer is canonical on both implementations.
	DeltaWriter writer;
	DeltaReader replay(fixture);
	while (replay.next(event)) {
		if (event.type == DeltaEvent::Type::File) {
			writer.addFile(event.path, event.data, event.mtime, event.ver, event.sha256);
		} else {
			writer.addDeletion(event.path, event.mtime, event.ver);
		}
	}
	TEST_ASSERT_EQUAL_UINT32(fixture.size(), writer.bytes().size());
	TEST_ASSERT_EQUAL_MEMORY(fixture.data(), writer.bytes().data(), fixture.size());
}

int main(void) {
	UNITY_BEGIN();
	RUN_TEST(test_writer_reader_round_trip);
	RUN_TEST(test_payload_may_contain_framing_bytes);
	RUN_TEST(test_quoted_paths_round_trip);
	RUN_TEST(test_path_traversal_rejected);
	RUN_TEST(test_truncated_payload_rejected);
	RUN_TEST(test_digest_mismatch_rejected);
	RUN_TEST(test_unknown_directive_rejected);
	RUN_TEST(test_unterminated_header_rejected);
	RUN_TEST(test_empty_lines_skipped);
	RUN_TEST(test_missing_header_fields_rejected);
	RUN_TEST(test_fixture_byte_parity);
	return UNITY_END();
}
