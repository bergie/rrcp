/*
 * RRCP C++ port — sync protocol verbs (§6.2). Mirrors the canonical
 * Python tests/test_sync_engine.py.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "unity.h"

#include <sys/stat.h>
#include <sys/time.h>

#include <utime.h>

#include <unistd.h>

#include "TestUtil.h"

namespace {

	const uint32_t T0 = 1795679000;
	const uint32_t NOW = T0 + 1000;

	Rrcp::PosixFs fs;

	struct EngineFixture {
		std::unique_ptr<RrcpTest::TempDir> tmp;
		Rrcp::SyncIndex* index;
		std::unique_ptr<Rrcp::SyncEngine> engine;

		EngineFixture(const std::string& node, const std::string& persistPath = "") {
			tmp = std::unique_ptr<RrcpTest::TempDir>(new RrcpTest::TempDir());
			owned = std::unique_ptr<Rrcp::SyncIndex>(
				new Rrcp::SyncIndex("notes", tmp->path(), node)
			);
			index = owned.get();
			engine = std::unique_ptr<Rrcp::SyncEngine>(
				new Rrcp::SyncEngine(*index, tmp->path(), &fs, NOW, persistPath)
			);
		}

		std::unique_ptr<Rrcp::SyncIndex> owned;

		void write(const std::string& rel, const Rrcp::Bytes& data, uint32_t mtime = T0) {
			std::string full = Rrcp::joinPath(tmp->path(), rel);
			fs.mkdirs(RrcpTest::parentOf(full));
			fs.writeFile(full, data);
			struct ::utimbuf ut;
			ut.actime = mtime;
			ut.modtime = mtime;
			::utime(full.c_str(), &ut);
		}

		Rrcp::Bytes read(const std::string& rel) {
			return fs.readFile(Rrcp::joinPath(tmp->path(), rel));
		}

		bool exists(const std::string& rel) {
			return fs.exists(Rrcp::joinPath(tmp->path(), rel));
		}
	};

	Rrcp::Bytes delta(const std::string& path, const Rrcp::Bytes& data, uint32_t mtime,
		const std::map<std::string, uint32_t>& ver) {
		Rrcp::DeltaWriter writer;
		writer.addFile(path, data, mtime, ver);
		return writer.bytes();
	}

	// Simulate a sync-pull round trip between two engines.
	void applyPull(Rrcp::SyncEngine& source, Rrcp::SyncEngine& target, const std::string& path) {
		Rrcp::Bytes pull_delta = source.buildPullDelta({ path });
		target.applyDelta(pull_delta);
	}

	std::unique_ptr<EngineFixture> alice;
	std::unique_ptr<EngineFixture> bob;

	// drop the shared fixtures between tests (Python's per-test setUp)
	void resetEngines() {
		alice.reset();
		bob.reset();
	}

}

void setUp(void) {
	resetEngines();
}
void tearDown(void) {
	resetEngines();
}

void test_syncthing_compatible_naming(void) {
	TEST_ASSERT_EQUAL_STRING(
		"notes/gear.sync-conflict-20261126-075200-tdeck.md",
		Rrcp::conflictName("notes/gear.md", "tdeck", 1795679520).c_str()
	);
}

void test_conflict_name_no_extension(void) {
	TEST_ASSERT_EQUAL_STRING(
		"Dockerfile.sync-conflict-19700101-000000-oe",
		Rrcp::conflictName("Dockerfile", "oe", 0).c_str()
	);
}

void test_build_parse_manifest_roundtrip(void) {
	std::vector<Rrcp::FileEntry> entries = {
		Rrcp::FileEntry("b.md", std::string(64, '1'), 2, 2, { { "a", 1 } }),
		Rrcp::FileEntry("a.md", std::string(64, '2'), 1, 1, { { "a", 2 } }),
	};
	Rrcp::Bytes payload = Rrcp::buildManifest(entries);
	std::vector<Rrcp::FileEntry> parsed = Rrcp::parseManifest(payload);
	TEST_ASSERT_EQUAL_INT(2, parsed.size());
	TEST_ASSERT_EQUAL_STRING("a.md", parsed[0].path.c_str());
	TEST_ASSERT_EQUAL_STRING("b.md", parsed[1].path.c_str());
}

void test_remote_new_paths_are_pulled(void) {
	alice = std::unique_ptr<EngineFixture>(new EngineFixture("alice"));
	bob = std::unique_ptr<EngineFixture>(new EngineFixture("bob"));
	bob->write("new.md", RrcpTest::bytesOf("from bob"));
	bob->engine->scan();
	Rrcp::ManifestDecision decision = alice->engine->receiveManifest(bob->engine->manifestPayload());
	TEST_ASSERT_EQUAL_INT(1, decision.pull.size());
	TEST_ASSERT_EQUAL_STRING("new.md", decision.pull[0].c_str());
	TEST_ASSERT_EQUAL_INT(0, decision.delta.size());
	TEST_ASSERT_EQUAL_INT(0, decision.conflicts.size());
}

void test_local_newer_content_is_pushed_as_delta(void) {
	alice = std::unique_ptr<EngineFixture>(new EngineFixture("alice"));
	bob = std::unique_ptr<EngineFixture>(new EngineFixture("bob"));
	alice->write("mine.md", RrcpTest::bytesOf("alice was here"));
	alice->engine->scan();  // alice:1
	// bob synced alice's v1 earlier, then edited his own copy on disk
	bob->index->entries["mine.md"] = Rrcp::FileEntry(
		"mine.md", std::string(64, '0'), T0, 3, { { "alice", 1 }, { "bob", 1 } }
	);
	bob->write("mine.md", RrcpTest::bytesOf("bob's follow-up edit"), T0 + 5);
	bob->engine->scan();  // bob:2, dominates alice:1
	Rrcp::ManifestDecision decision = bob->engine->receiveManifest(alice->engine->manifestPayload());
	TEST_ASSERT_EQUAL_INT(0, decision.pull.size());
	Rrcp::Bytes wire = decision.delta;
	TEST_ASSERT_NOT_NULL(memmem(wire.data(), wire.size(), "#! rncp-file", 11));
}

void test_same_content_different_history_is_conflict_without_pull(void) {
	alice = std::unique_ptr<EngineFixture>(new EngineFixture("alice"));
	bob = std::unique_ptr<EngineFixture>(new EngineFixture("bob"));
	alice->write("same.md", RrcpTest::bytesOf("identical"));
	alice->engine->scan();
	bob->write("same.md", RrcpTest::bytesOf("identical"));
	bob->engine->scan();
	Rrcp::ManifestDecision decision = bob->engine->receiveManifest(alice->engine->manifestPayload());
	TEST_ASSERT_EQUAL_INT(0, decision.pull.size());
	TEST_ASSERT_EQUAL_INT(1, decision.conflicts.size());
	TEST_ASSERT_EQUAL_STRING("same.md", decision.conflicts[0].c_str());
}

void test_concurrent_edits_pull_and_conflict(void) {
	alice = std::unique_ptr<EngineFixture>(new EngineFixture("alice"));
	bob = std::unique_ptr<EngineFixture>(new EngineFixture("bob"));
	alice->write("hot.md", RrcpTest::bytesOf("alice edit"));
	alice->engine->scan();
	bob->write("hot.md", RrcpTest::bytesOf("bob edit"));
	bob->engine->scan();
	Rrcp::ManifestDecision decision = bob->engine->receiveManifest(alice->engine->manifestPayload());
	bool pulled = false;
	for (const auto& path : decision.pull) {
		if (path == "hot.md") {
			pulled = true;
		}
	}
	TEST_ASSERT_TRUE(pulled);
	TEST_ASSERT_EQUAL_INT(1, decision.conflicts.size());
	TEST_ASSERT_EQUAL_STRING("hot.md", decision.conflicts[0].c_str());
}

void test_new_file_written_atomically_with_dirs(void) {
	alice = std::unique_ptr<EngineFixture>(new EngineFixture("alice"));
	Rrcp::ApplyResult result = alice->engine->applyDelta(
		delta("deep/nested/file.md", RrcpTest::bytesOf("payload"), T0, { { "bob", 1 } })
	);
	TEST_ASSERT_EQUAL_INT(1, result.written.size());
	TEST_ASSERT_EQUAL_STRING("deep/nested/file.md", result.written[0].c_str());
	Rrcp::Bytes got = alice->read("deep/nested/file.md");
	TEST_ASSERT_EQUAL_INT(7, got.size());
	TEST_ASSERT_EQUAL_HEX8_ARRAY("payload", got.data(), 7);
	Rrcp::FileEntry& entry = alice->index->entries["deep/nested/file.md"];
	TEST_ASSERT_EQUAL_UINT32(1, entry.ver.at("bob"));
	// receiving is not an edit: no local counter was bumped
	TEST_ASSERT_EQUAL_INT(0, entry.ver.count("alice"));
	// staging dir left empty
	TEST_ASSERT_EQUAL_INT(0, fs.listDir(Rrcp::joinPath(alice->tmp->path(), ".rrcp-tmp")).size());
}

void test_local_newer_delta_rejected(void) {
	alice = std::unique_ptr<EngineFixture>(new EngineFixture("alice"));
	alice->write("hot.md", RrcpTest::bytesOf("alice v1 then v2"));
	alice->engine->scan();  // alice:1
	// alice edits again: alice strictly dominates bob's stale delta
	Rrcp::FileEntry& entry = alice->index->entries["hot.md"];
	alice->index->bumpEntry("hot.md", entry.sha256, T0 + 5, 17, false);
	Rrcp::ApplyResult result = alice->engine->applyDelta(
		delta("hot.md", RrcpTest::bytesOf("stale bob content"), T0, { { "alice", 1 } })
	);
	TEST_ASSERT_EQUAL_INT(1, result.rejected.size());
	TEST_ASSERT_EQUAL_STRING("hot.md", result.rejected[0].c_str());
	TEST_ASSERT_EQUAL_INT(0, result.written.size());
	Rrcp::Bytes got = alice->read("hot.md");
	TEST_ASSERT_EQUAL_HEX8_ARRAY("alice v1 then v2", got.data(), 16);
}

void test_conflicting_edit_preserves_loser(void) {
	alice = std::unique_ptr<EngineFixture>(new EngineFixture("tdeck"));
	alice->index->node = "tdeck";
	alice->write("hot.md", RrcpTest::bytesOf("tdeck edit"));
	alice->engine->scan();
	Rrcp::ApplyResult result = alice->engine->applyDelta(
		delta("hot.md", RrcpTest::bytesOf("alice edit"), T0, { { "alice", 1 } })
	);
	TEST_ASSERT_EQUAL_INT(1, result.conflicts.size());
	TEST_ASSERT_EQUAL_STRING("hot.md", result.conflicts[0].first.c_str());
	TEST_ASSERT_EQUAL_STRING(
		"hot.sync-conflict-20261126-080000-tdeck.md", result.conflicts[0].second.c_str()
	);
	// incoming version wins the canonical path
	Rrcp::Bytes got = alice->read("hot.md");
	TEST_ASSERT_EQUAL_HEX8_ARRAY("alice edit", got.data(), 10);
	TEST_ASSERT_EQUAL_INT(1, alice->index->entries["hot.md"].ver.count("alice"));
	// the loser is preserved verbatim
	Rrcp::Bytes loser = alice->read("hot.sync-conflict-20261126-080000-tdeck.md");
	TEST_ASSERT_EQUAL_HEX8_ARRAY("tdeck edit", loser.data(), 10);
}

void test_identical_content_adopts_history_without_write(void) {
	alice = std::unique_ptr<EngineFixture>(new EngineFixture("alice"));
	alice->write("same.md", RrcpTest::bytesOf("identical"));
	alice->engine->scan();
	Rrcp::ApplyResult result = alice->engine->applyDelta(
		delta("same.md", RrcpTest::bytesOf("identical"), T0 + 5, { { "bob", 3 }, { "alice", 1 } })
	);
	TEST_ASSERT_EQUAL_INT(1, result.written.size());
	TEST_ASSERT_EQUAL_STRING("same.md", result.written[0].c_str());
	Rrcp::FileEntry& entry = alice->index->entries["same.md"];
	TEST_ASSERT_EQUAL_INT(3, entry.ver.at("bob"));
	TEST_ASSERT_EQUAL_UINT32(T0 + 5, entry.mtime);
}

void test_equal_vectors_divergent_content_keeps_ours(void) {
	alice = std::unique_ptr<EngineFixture>(new EngineFixture("alice"));
	alice->write("odd.md", RrcpTest::bytesOf("ours"));
	alice->engine->scan();
	// fabricate a delta claiming the same vector but different content
	Rrcp::ApplyResult result = alice->engine->applyDelta(
		delta("odd.md", RrcpTest::bytesOf("theirs"), T0, { { "alice", 1 } })
	);
	TEST_ASSERT_EQUAL_INT(1, result.rejected.size());
	TEST_ASSERT_EQUAL_STRING("odd.md", result.rejected[0].c_str());
	Rrcp::Bytes got = alice->read("odd.md");
	TEST_ASSERT_EQUAL_HEX8_ARRAY("ours", got.data(), 4);
}

void test_tombstone_resurrection_when_delta_newer(void) {
	alice = std::unique_ptr<EngineFixture>(new EngineFixture("alice"));
	alice->index->bumpEntry("back.md", "", T0, 0, true);
	Rrcp::ApplyResult result = alice->engine->applyDelta(
		delta("back.md", RrcpTest::bytesOf("alive again"), T0 + 5, { { "bob", 1 } })
	);
	TEST_ASSERT_EQUAL_INT(1, result.written.size());
	TEST_ASSERT_FALSE(alice->index->entries["back.md"].deleted);
}

void test_our_newer_tombstone_rejects_file(void) {
	alice = std::unique_ptr<EngineFixture>(new EngineFixture("alice"));
	// local deletion history strictly dominates bob's file version
	alice->index->bumpEntry("gone.md", "", T0, 0, true);
	alice->index->bumpEntry("gone.md", "", T0 + 50, 0, true);
	Rrcp::ApplyResult result = alice->engine->applyDelta(
		delta("gone.md", RrcpTest::bytesOf("zombie"), T0, { { "alice", 1 } })
	);
	TEST_ASSERT_EQUAL_INT(1, result.rejected.size());
	TEST_ASSERT_EQUAL_STRING("gone.md", result.rejected[0].c_str());
	TEST_ASSERT_TRUE(alice->index->entries["gone.md"].deleted);
	TEST_ASSERT_FALSE(alice->exists("gone.md"));
}

void test_strictly_newer_deletion_removes_file(void) {
	alice = std::unique_ptr<EngineFixture>(new EngineFixture("alice"));
	alice->write("doomed.md", RrcpTest::bytesOf("data"));
	alice->engine->scan();  // alice:1
	// bob synced alice's v1 and then deleted his copy: bob's tombstone
	// strictly dominates alice's current version
	Rrcp::DeltaWriter tomb;
	tomb.addDeletion("doomed.md", T0 + 10, { { "alice", 1 }, { "bob", 2 } });
	Rrcp::ApplyResult result = alice->engine->applyDelta(tomb.bytes());
	TEST_ASSERT_EQUAL_INT(1, result.deleted.size());
	TEST_ASSERT_EQUAL_STRING("doomed.md", result.deleted[0].c_str());
	TEST_ASSERT_FALSE(alice->exists("doomed.md"));
	TEST_ASSERT_TRUE(alice->index->entries["doomed.md"].deleted);
	TEST_ASSERT_EQUAL_INT(1, alice->index->entries["doomed.md"].ver.at("alice"));
	TEST_ASSERT_EQUAL_INT(2, alice->index->entries["doomed.md"].ver.at("bob"));
}

void test_stale_deletion_ignored(void) {
	alice = std::unique_ptr<EngineFixture>(new EngineFixture("alice"));
	alice->write("alive.md", RrcpTest::bytesOf("data"));
	alice->engine->scan();  // alice:1
	Rrcp::DeltaWriter stale;
	stale.addDeletion("alive.md", T0 - 100, { { "bob", 1 } });
	Rrcp::ApplyResult result = alice->engine->applyDelta(stale.bytes());
	// incomparable tombstone never destroys content
	TEST_ASSERT_EQUAL_INT(0, result.deleted.size());
	TEST_ASSERT_EQUAL_INT(1, result.rejected.size());
	TEST_ASSERT_TRUE(alice->exists("alive.md"));
}

void test_deletion_of_unknown_path_adopted(void) {
	alice = std::unique_ptr<EngineFixture>(new EngineFixture("alice"));
	Rrcp::DeltaWriter tomb;
	tomb.addDeletion("never-had.md", T0, { { "bob", 4 } });
	Rrcp::ApplyResult result = alice->engine->applyDelta(tomb.bytes());
	TEST_ASSERT_EQUAL_INT(1, result.deleted.size());
	TEST_ASSERT_EQUAL_STRING("never-had.md", result.deleted[0].c_str());
	TEST_ASSERT_TRUE(alice->index->entries["never-had.md"].deleted);
}

void test_write_through_symlinked_directory_rejected(void) {
	// §8 symlink containment: an inbound delta must not write through
	// a symlinked directory component to anywhere outside the root
	alice = std::unique_ptr<EngineFixture>(new EngineFixture("alice"));
	RrcpTest::TempDir outside;
	::symlink(outside.path().c_str(), Rrcp::joinPath(alice->tmp->path(), "link").c_str());
	TEST_ASSERT_THROW_RRCP(alice->engine->applyDelta(
		delta("link/evil.md", RrcpTest::bytesOf("pwned"), T0, { { "bob", 1 } })
	));
	TEST_ASSERT_EQUAL_INT(0, fs.listDir(outside.path()).size());
	TEST_ASSERT_EQUAL_INT(0, alice->index->entries.count("link/evil.md"));
}

void test_deletion_through_symlinked_directory_rejected(void) {
	alice = std::unique_ptr<EngineFixture>(new EngineFixture("alice"));
	RrcpTest::TempDir outside;
	fs.writeFile(Rrcp::joinPath(outside.path(), "victim.md"), RrcpTest::bytesOf("outside data"));
	::symlink(outside.path().c_str(), Rrcp::joinPath(alice->tmp->path(), "link").c_str());
	// a stale entry pretends the victim was once synced under link/
	alice->index->bumpEntry("link/victim.md", std::string(64, '2'), T0, 12, false);
	Rrcp::DeltaWriter tomb;
	tomb.addDeletion("link/victim.md", T0, { { "alice", 1 }, { "bob", 9 } });
	TEST_ASSERT_THROW_RRCP(alice->engine->applyDelta(tomb.bytes()));
	TEST_ASSERT_TRUE(fs.isFile(Rrcp::joinPath(outside.path(), "victim.md")));
}

void test_bidirectional_convergence(void) {
	alice = std::unique_ptr<EngineFixture>(new EngineFixture("alice"));
	bob = std::unique_ptr<EngineFixture>(new EngineFixture("bob"));

	alice->write("shared.md", RrcpTest::bytesOf("v1"));
	alice->engine->scan();
	Rrcp::ManifestDecision decision = bob->engine->receiveManifest(alice->engine->manifestPayload());
	for (const auto& path : decision.pull) {
		applyPull(*alice->engine, *bob->engine, path);
	}
	TEST_ASSERT_EQUAL_STRING(
		alice->index->entries["shared.md"].sha256.c_str(),
		bob->index->entries["shared.md"].sha256.c_str()
	);

	// both edit concurrently -> conflict on bob's side, alice keeps hers
	alice->write("shared.md", RrcpTest::bytesOf("alice v2"), T0 + 10);
	alice->engine->scan();
	bob->write("shared.md", RrcpTest::bytesOf("bob v2"), T0 + 10);
	bob->engine->scan();
	Rrcp::ManifestDecision decision_b = bob->engine->receiveManifest(alice->engine->manifestPayload());
	TEST_ASSERT_EQUAL_INT(1, decision_b.conflicts.size());
	TEST_ASSERT_EQUAL_STRING("shared.md", decision_b.conflicts[0].c_str());
	for (const auto& path : decision_b.pull) {
		applyPull(*alice->engine, *bob->engine, path);
	}
	Rrcp::Bytes got = bob->read("shared.md");
	TEST_ASSERT_EQUAL_HEX8_ARRAY("alice v2", got.data(), 8);
	TEST_ASSERT_TRUE(bob->exists("shared.sync-conflict-20261126-080000-bob.md"));

	// bob's local conflict-losers are ignored by the scanner (mandatory
	// ignore), so alice's canonical file converges
	Rrcp::ManifestDecision decision_a = alice->engine->receiveManifest(bob->engine->manifestPayload());
	TEST_ASSERT_EQUAL_INT(0, decision_a.pull.size());
}

void test_apply_delta_persists_and_restart_resumes(void) {
	RrcpTest::TempDir base;
	std::string indexPath = Rrcp::joinPath(base.path(), "state/sync-notes.ndb");
	alice = std::unique_ptr<EngineFixture>(new EngineFixture("alice", indexPath));
	alice->engine->applyDelta(delta("kept.md", RrcpTest::bytesOf("persisted"), T0, { { "bob", 1 } }));
	TEST_ASSERT_TRUE(fs.isFile(indexPath));
	// a fresh daemon (new engine + fresh index) resumes from §6.1 state
	Rrcp::SyncIndex reloaded = Rrcp::SyncIndex::parse(fs.readFile(indexPath));
	reloaded.node = "alice";
	Rrcp::SyncEngine restarted(reloaded, alice->tmp->path(), &fs, NOW, indexPath);
	TEST_ASSERT_EQUAL_INT(1, restarted.index().entries.count("kept.md"));
	TEST_ASSERT_EQUAL_INT(1, restarted.index().entries["kept.md"].ver.at("bob"));
	// the on-disk file matches the resumed entry, so the scanner does
	// NOT re-version existing files after a restart
	Rrcp::ScanResult result = restarted.scan();
	TEST_ASSERT_EQUAL_INT(0, result.changed.size());
}

void test_scan_persists_new_files(void) {
	RrcpTest::TempDir base;
	std::string indexPath = Rrcp::joinPath(base.path(), "sync-notes.ndb");
	alice = std::unique_ptr<EngineFixture>(new EngineFixture("alice", indexPath));
	alice->write("doc.md", RrcpTest::bytesOf("local edit"));
	alice->engine->scan();
	Rrcp::SyncIndex reloaded = Rrcp::SyncIndex::parse(fs.readFile(indexPath));
	TEST_ASSERT_EQUAL_INT(1, reloaded.entries.count("doc.md"));
	TEST_ASSERT_EQUAL_INT(1, reloaded.entries["doc.md"].ver.at("alice"));
}

void test_no_persist_path_keeps_engine_memory_only(void) {
	alice = std::unique_ptr<EngineFixture>(new EngineFixture("alice"));
	alice->engine->applyDelta(delta("x.md", RrcpTest::bytesOf("x"), T0, { { "b", 1 } }));
	// nothing written outside the share (the staging dir is normal)
	std::vector<std::string> names = fs.listDir(alice->tmp->path());
	std::vector<std::string> top;
	for (const auto& name : names) {
		if (name != ".rrcp-tmp") {
			top.push_back(name);
		}
	}
	TEST_ASSERT_EQUAL_INT(1, top.size());
	TEST_ASSERT_EQUAL_STRING("x.md", top[0].c_str());
}

int main(void) {
	UNITY_BEGIN();
	RUN_TEST(test_syncthing_compatible_naming);
	RUN_TEST(test_conflict_name_no_extension);
	RUN_TEST(test_build_parse_manifest_roundtrip);
	RUN_TEST(test_remote_new_paths_are_pulled);
	RUN_TEST(test_local_newer_content_is_pushed_as_delta);
	RUN_TEST(test_same_content_different_history_is_conflict_without_pull);
	RUN_TEST(test_concurrent_edits_pull_and_conflict);
	RUN_TEST(test_new_file_written_atomically_with_dirs);
	RUN_TEST(test_local_newer_delta_rejected);
	RUN_TEST(test_conflicting_edit_preserves_loser);
	RUN_TEST(test_identical_content_adopts_history_without_write);
	RUN_TEST(test_equal_vectors_divergent_content_keeps_ours);
	RUN_TEST(test_tombstone_resurrection_when_delta_newer);
	RUN_TEST(test_our_newer_tombstone_rejects_file);
	RUN_TEST(test_strictly_newer_deletion_removes_file);
	RUN_TEST(test_stale_deletion_ignored);
	RUN_TEST(test_deletion_of_unknown_path_adopted);
	RUN_TEST(test_write_through_symlinked_directory_rejected);
	RUN_TEST(test_deletion_through_symlinked_directory_rejected);
	RUN_TEST(test_bidirectional_convergence);
	RUN_TEST(test_apply_delta_persists_and_restart_resumes);
	RUN_TEST(test_scan_persists_new_files);
	RUN_TEST(test_no_persist_path_keeps_engine_memory_only);
	return UNITY_END();
}
