/*
 * RRCP C++ port — share scanner (§6.1). Mirrors the canonical Python
 * tests/test_sync_scanner.py.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "unity.h"

#include <sys/stat.h>

#include <utime.h>

#include <unistd.h>

#include "TestUtil.h"

namespace {

	const uint32_t T0 = 1795679000;

	Rrcp::PosixFs fs;

	struct ScannerFixture {
		std::unique_ptr<RrcpTest::TempDir> tmp;
		std::unique_ptr<Rrcp::SyncIndex> index;
		std::unique_ptr<Rrcp::ShareScanner> scanner;

		ScannerFixture() {
			tmp = std::unique_ptr<RrcpTest::TempDir>(new RrcpTest::TempDir());
			index = std::unique_ptr<Rrcp::SyncIndex>(
				new Rrcp::SyncIndex("notes", tmp->path(), "tdeck")
			);
			scanner = std::unique_ptr<Rrcp::ShareScanner>(
				new Rrcp::ShareScanner(*index, tmp->path(), &fs, T0)
			);
		}

		std::string write(const std::string& rel, const Rrcp::Bytes& data, uint32_t mtime = T0) {
			std::string full = Rrcp::joinPath(tmp->path(), rel);
			fs.mkdirs(RrcpTest::parentOf(full));
			fs.writeFile(full, data);
			struct ::utimbuf ut;
			ut.actime = mtime;
			ut.modtime = mtime;
			::utime(full.c_str(), &ut);
			return full;
		}
	};

	std::unique_ptr<ScannerFixture> fixture;

}

void setUp(void) {
	fixture.reset(new ScannerFixture());
}
void tearDown(void) {
	fixture.reset();
}

void test_new_files_are_versioned_once(void) {
	fixture->write("gear/anchor-watch.md", RrcpTest::bytesOf("anchor"));
	Rrcp::ScanResult result = fixture->scanner->scan();
	TEST_ASSERT_EQUAL_INT(1, result.changed.size());
	TEST_ASSERT_EQUAL_STRING("gear/anchor-watch.md", result.changed[0].path.c_str());
	Rrcp::FileEntry& entry = fixture->index->entries["gear/anchor-watch.md"];
	TEST_ASSERT_EQUAL_UINT32(1, entry.ver.at("tdeck"));
	TEST_ASSERT_EQUAL_STRING(
		Rrcp::hashFile(fs, Rrcp::joinPath(fixture->tmp->path(), "gear/anchor-watch.md")).c_str(),
		entry.sha256.c_str()
	);
	// idempotent: second scan finds no changes
	TEST_ASSERT_EQUAL_INT(0, fixture->scanner->scan().changed.size());
}

void test_content_edit_bumps_counter(void) {
	std::string full = fixture->write("a.md", RrcpTest::bytesOf("one"));
	fixture->scanner->scan();
	struct ::utimbuf ut;
	ut.actime = T0 + 10;
	ut.modtime = T0 + 10;
	::utime(full.c_str(), &ut);
	fixture->write("a.md", RrcpTest::bytesOf("two"), T0 + 10);
	fixture->scanner->scan();
	TEST_ASSERT_EQUAL_UINT32(2, fixture->index->entries["a.md"].ver.at("tdeck"));
	// idempotent: re-scan finds no changes now
	TEST_ASSERT_EQUAL_INT(0, fixture->scanner->scan().changed.size());
}

void test_mtime_only_change_does_not_bump(void) {
	std::string full = fixture->write("a.md", RrcpTest::bytesOf("same"));
	fixture->scanner->scan();
	struct ::utimbuf ut;
	ut.actime = T0 + 99;
	ut.modtime = T0 + 99;
	::utime(full.c_str(), &ut);
	Rrcp::ScanResult result = fixture->scanner->scan();
	TEST_ASSERT_EQUAL_INT(0, result.changed.size());
	TEST_ASSERT_EQUAL_UINT32(T0 + 99, fixture->index->entries["a.md"].mtime);
	TEST_ASSERT_EQUAL_UINT32(1, fixture->index->entries["a.md"].ver.at("tdeck"));
}

void test_deletion_creates_tombstone(void) {
	fixture->write("gone.md", RrcpTest::bytesOf("bye"));
	fixture->scanner->scan();
	fs.remove(Rrcp::joinPath(fixture->tmp->path(), "gone.md"));
	Rrcp::ScanResult result = fixture->scanner->scan();
	Rrcp::FileEntry& entry = fixture->index->entries["gone.md"];
	TEST_ASSERT_TRUE(entry.deleted);
	TEST_ASSERT_EQUAL_UINT32(2, entry.ver.at("tdeck"));
	TEST_ASSERT_EQUAL_INT(1, result.changed.size());
	TEST_ASSERT_EQUAL_STRING("gone.md", result.changed[0].path.c_str());
}

void test_recreated_file_resurrects_entry(void) {
	std::string full = fixture->write("back.md", RrcpTest::bytesOf("v1"));
	fixture->scanner->scan();
	fs.remove(full);
	fixture->scanner->scan();
	fixture->write("back.md", RrcpTest::bytesOf("v2"), T0 + 5);
	fixture->scanner->scan();
	Rrcp::FileEntry& entry = fixture->index->entries["back.md"];
	TEST_ASSERT_FALSE(entry.deleted);
	TEST_ASSERT_EQUAL_UINT32(3, entry.ver.at("tdeck"));
}

void test_mandatory_and_configured_ignores(void) {
	for (const char* rel : { ".stfolder/keep", ".stversions/old.md", ".syncthing.a.tmp", ".rrcp-tmp/x" }) {
		fixture->write(rel, RrcpTest::bytesOf("x"));
	}
	fixture->write(".hidden.md", RrcpTest::bytesOf("x"));
	fixture->write("scratch.tmp", RrcpTest::bytesOf("x"));
	fixture->write("keep.md", RrcpTest::bytesOf("keep"));
	fixture->scanner->scan();
	TEST_ASSERT_EQUAL_INT(1, fixture->index->entries.size());
	TEST_ASSERT_EQUAL_INT(1, fixture->index->entries.count("keep.md"));
}

void test_ignored_directories_are_not_descended(void) {
	std::string nested = Rrcp::joinPath(
		Rrcp::joinPath(fixture->tmp->path(), ".stfolder"), "deep"
	);
	fs.mkdirs(nested);
	fs.writeFile(Rrcp::joinPath(nested, "deep.md"), RrcpTest::bytesOf("x"));
	fixture->scanner->scan();
	TEST_ASSERT_EQUAL_INT(0, fixture->index->entries.size());
}

void test_oversized_files_skipped_not_versioned(void) {
	fixture->index->max_file_bytes = 4;
	fixture->write("big.md", RrcpTest::bytesOf("123456"));
	fixture->write("ok.md", RrcpTest::bytesOf("ok"));
	Rrcp::ScanResult result = fixture->scanner->scan();
	TEST_ASSERT_EQUAL_INT(1, result.skipped.size());
	TEST_ASSERT_EQUAL_STRING("big.md", result.skipped[0].c_str());
	TEST_ASSERT_EQUAL_INT(1, fixture->index->entries.size());
	TEST_ASSERT_EQUAL_INT(1, fixture->index->entries.count("ok.md"));
}

void test_symlinks_are_never_versioned(void) {
	// §8: a symlinked file would leak its target into the manifest
	RrcpTest::TempDir outside;
	fs.writeFile(Rrcp::joinPath(outside.path(), "secret.md"), RrcpTest::bytesOf("secret"));
	::symlink(Rrcp::joinPath(outside.path(), "secret.md").c_str(),
		Rrcp::joinPath(fixture->tmp->path(), "leak.md").c_str());
	fixture->write("normal.md", RrcpTest::bytesOf("normal"));
	Rrcp::ScanResult result = fixture->scanner->scan();
	TEST_ASSERT_EQUAL_INT(0, fixture->index->entries.count("leak.md"));
	TEST_ASSERT_EQUAL_INT(1, fixture->index->entries.count("normal.md"));
	TEST_ASSERT_EQUAL_INT(1, result.changed.size());
	TEST_ASSERT_EQUAL_STRING("normal.md", result.changed[0].path.c_str());
}

void test_is_ignored_matches_basename_and_relpath(void) {
	std::vector<std::string> patterns = { "*.tmp" };
	TEST_ASSERT_TRUE(Rrcp::isIgnored("x.tmp", patterns));
	TEST_ASSERT_TRUE(Rrcp::isIgnored("sub/y.tmp", patterns));
	TEST_ASSERT_FALSE(Rrcp::isIgnored("notes.md", patterns));
}

int main(void) {
	UNITY_BEGIN();
	RUN_TEST(test_new_files_are_versioned_once);
	RUN_TEST(test_content_edit_bumps_counter);
	RUN_TEST(test_mtime_only_change_does_not_bump);
	RUN_TEST(test_deletion_creates_tombstone);
	RUN_TEST(test_recreated_file_resurrects_entry);
	RUN_TEST(test_mandatory_and_configured_ignores);
	RUN_TEST(test_ignored_directories_are_not_descended);
	RUN_TEST(test_oversized_files_skipped_not_versioned);
	RUN_TEST(test_symlinks_are_never_versioned);
	RUN_TEST(test_is_ignored_matches_basename_and_relpath);
	return UNITY_END();
}
