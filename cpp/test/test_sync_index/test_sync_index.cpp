/*
 * Share index and version vectors — SPEC.md §6.1, §6.2. Mirrors the
 * canonical Python tests/test_sync_index.py plus the committed parity
 * fixture.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "unity.h"

#include "TestUtil.h"

using Rrcp::FileEntry;
using Rrcp::SyncIndex;
using Rrcp::Verdict;

void setUp(void) {}
void tearDown(void) {}

static std::map<std::string, uint32_t> ver(std::map<std::string, uint32_t> pairs) {
	return pairs;
}

static void test_parse_and_serialize_round_trip(void) {
	Rrcp::Bytes fixture = RrcpTest::readFixture("share-notes.ndb");
	SyncIndex index = SyncIndex::parse(fixture);

	TEST_ASSERT_EQUAL_STRING("notes", index.share.c_str());
	TEST_ASSERT_EQUAL_STRING("/notes", index.root.c_str());
	TEST_ASSERT_EQUAL_STRING("tdeck", index.node.c_str());
	TEST_ASSERT_EQUAL_UINT32(42, index.seq);
	TEST_ASSERT_EQUAL_UINT32(65536, index.max_file_bytes);
	TEST_ASSERT_EQUAL_UINT32(3, index.entries.size());

	// Real-world note names survive the wire format byte-exactly (§6.1).
	TEST_ASSERT_TRUE(index.entries.count("gear/anchor-watch.md"));
	TEST_ASSERT_TRUE(index.entries.count("logbook/2026-11-26.md"));
	TEST_ASSERT_TRUE(index.entries.count("My Notes/Zettelkästen ✓.md"));

	const FileEntry& anchor = index.entries.at("gear/anchor-watch.md");
	TEST_ASSERT_EQUAL_UINT32(1420, anchor.size);
	TEST_ASSERT_EQUAL_UINT32(1795679000, anchor.mtime);
	TEST_ASSERT_FALSE(anchor.deleted);
	TEST_ASSERT_EQUAL_UINT32(12, anchor.ver.at("tdeck"));
	TEST_ASSERT_EQUAL_UINT32(8, anchor.ver.at("lilleoe"));

	// Serialize must reproduce the fixture bytes byte-for-byte.
	std::string out = index.serialize();
	TEST_ASSERT_EQUAL_UINT32(fixture.size(), out.size());
	TEST_ASSERT_EQUAL_MEMORY(fixture.data(), out.data(), fixture.size());
}

static void test_parse_missing_header_fields(void) {
	TEST_ASSERT_THROW_RRCP(SyncIndex::parse("share=notes\nnode=tdeck\n\n"));
	TEST_ASSERT_THROW_RRCP(SyncIndex::parse("share=notes\n"));
	TEST_ASSERT_THROW_RRCP(SyncIndex::parse("garbage\n"));
}

static void test_parse_duplicate_path(void) {
	std::string body =
		"share=notes\nroot=/notes\nnode=tdeck\n\n"
		"path=a.md sha256=" + std::string(64, 'a') + " mtime=1 size=1 ver=tdeck:1 deleted=0\n"
		"path=a.md sha256=" + std::string(64, 'b') + " mtime=1 size=1 ver=tdeck:1 deleted=0\n";
	TEST_ASSERT_THROW_RRCP(SyncIndex::parse(body));
}

static void test_entry_validation(void) {
	// §8 path guards on index entries.
	std::string sha(64, 'a');
	TEST_ASSERT_THROW_RRCP(FileEntry("/abs.md", sha, 0, 0, ver({{"n", 1}})));
	TEST_ASSERT_THROW_RRCP(FileEntry("../up.md", sha, 0, 0, ver({{"n", 1}})));
	TEST_ASSERT_THROW_RRCP(FileEntry("a\\b.md", sha, 0, 0, ver({{"n", 1}})));
	TEST_ASSERT_THROW_RRCP(FileEntry("x.md", "nothex", 0, 0, ver({{"n", 1}})));

	// Spaces and unicode are legal (§6.1).
	FileEntry quoted("My Notes/Zettelkästen ✓.md", sha, 0, 0, ver({{"n", 1}}));
	TEST_ASSERT_EQUAL_STRING("My Notes/Zettelkästen ✓.md", quoted.path.c_str());
}

static void test_version_vector_parse_format(void) {
	auto parsed = Rrcp::parseVer("tdeck:12,lilleoe:8");
	TEST_ASSERT_EQUAL_UINT32(2, parsed.size());
	TEST_ASSERT_EQUAL_UINT32(12, parsed["tdeck"]);
	TEST_ASSERT_EQUAL_UINT32(8, parsed["lilleoe"]);
	TEST_ASSERT_EQUAL_STRING("lilleoe:8,tdeck:12", Rrcp::formatVer(parsed).c_str());

	TEST_ASSERT_THROW_RRCP(Rrcp::parseVer("tdeck"));
	TEST_ASSERT_THROW_RRCP(Rrcp::parseVer("tdeck:x"));
	TEST_ASSERT_THROW_RRCP(Rrcp::parseVer(":12"));
}

static void test_version_vector_comparison(void) {
	// §6.2 three-way verdict.
	TEST_ASSERT_EQUAL(Verdict::EQUAL, Rrcp::compareVectors(ver({{"a", 1}}), ver({{"a", 1}})));
	TEST_ASSERT_EQUAL(
		Verdict::NEWER,
		Rrcp::compareVectors(ver({{"a", 2}}), ver({{"a", 1}}))
	);
	TEST_ASSERT_EQUAL(
		Verdict::OLDER,
		Rrcp::compareVectors(ver({{"a", 1}}), ver({{"a", 2}}))
	);
	TEST_ASSERT_EQUAL(
		Verdict::NEWER,
		Rrcp::compareVectors(ver({{"a", 1}, {"b", 1}}), ver({{"a", 1}}))
	);
	// Concurrent modification.
	TEST_ASSERT_EQUAL(
		Verdict::CONFLICT,
		Rrcp::compareVectors(ver({{"a", 2}}), ver({{"b", 2}}))
	);
	TEST_ASSERT_EQUAL(
		Verdict::CONFLICT,
		Rrcp::compareVectors(ver({{"a", 2}, {"b", 1}}), ver({{"a", 1}, {"b", 2}}))
	);
}

static void test_bump_entry_creates_and_increments(void) {
	SyncIndex index("notes", "/notes", "tdeck");
	FileEntry first = index.bumpEntry("a.md", std::string(64, 'f'), 100, 10);
	TEST_ASSERT_EQUAL_UINT32(1, first.ver.at("tdeck"));
	// bumpEntry touches only the entry — the share seq moves via bumpSeq.
	TEST_ASSERT_EQUAL_UINT32(0, index.seq);

	// A local edit bumps this node's counter only (§6.1).
	index.bumpEntry("a.md", std::string(64, 'f'), 200, 10);
	TEST_ASSERT_EQUAL_UINT32(2, index.entries.at("a.md").ver.at("tdeck"));
	TEST_ASSERT_EQUAL_UINT32(0, index.seq);

	// Tombstones keep the previous vector and increment it (§6.1).
	FileEntry tomb = index.bumpEntry("a.md", "", 300, 0, true);
	TEST_ASSERT_TRUE(tomb.deleted);
	TEST_ASSERT_EQUAL_UINT32(3, tomb.ver.at("tdeck"));
	// Tombstones carry the empty-payload digest.
	TEST_ASSERT_EQUAL_STRING(Rrcp::EMPTY_SHA256, tomb.sha256.c_str());
}

static void test_prune_tombstones(void) {
	SyncIndex index("notes", "/notes", "tdeck");
	index.bumpEntry("old.md", "", 100, 0, true);
	index.bumpEntry("fresh.md", "", 1795679500, 0, true);
	index.bumpEntry("live.md", std::string(64, 'a'), 100, 5, false);

	auto removed = index.pruneTombstones(100 + Rrcp::DELETION_HORIZON_SECONDS + 1);
	TEST_ASSERT_EQUAL_UINT32(1, removed.size());
	TEST_ASSERT_EQUAL_STRING("old.md", removed[0].c_str());
	TEST_ASSERT_TRUE(index.entries.count("fresh.md"));
	TEST_ASSERT_TRUE(index.entries.count("live.md"));
}

int main(void) {
	UNITY_BEGIN();
	RUN_TEST(test_parse_and_serialize_round_trip);
	RUN_TEST(test_parse_missing_header_fields);
	RUN_TEST(test_parse_duplicate_path);
	RUN_TEST(test_entry_validation);
	RUN_TEST(test_version_vector_parse_format);
	RUN_TEST(test_version_vector_comparison);
	RUN_TEST(test_bump_entry_creates_and_increments);
	RUN_TEST(test_prune_tombstones);
	return UNITY_END();
}
