/*
 * RRCP C++ port — sneakernet exchange (§4.3). Mirrors the canonical
 * Python tests/test_sneakernet.py: the two-phase mount operation, custody
 * retention, media policy (grade/ETA/budget/addressing), junk handling,
 * and a full bidirectional convergence round trip where a courier stick
 * carries the §6.2 verb loop between two never-connected nodes — every
 * job under Dacar enforcement, dispatched with bearer=sneakernet.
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
	const uint32_t NOW = T0 + 60;

	Rrcp::Bytes SALT;

	Rrcp::Bytes ownerKey() {
		Rrcp::Bytes out;
		(void)Rrcp::hexToBytes(
			"e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff0001020304050607", out
		);
		return out;
	}

	Rrcp::Bytes ownerHash() {
		Rrcp::Bytes out;
		(void)Rrcp::hexToBytes("abd754a99553f44dd1d8c5dff43b00a4", out);
		return out;
	}

	Rrcp::Bytes ownerPub() {
		Rrcp::Bytes out;
		(void)Rrcp::hexToBytes(
			"de8f149f39bde3c99971dc6141dda6afc1a185de14af7c52f702ff5aaaf51ae8", out
		);
		return out;
	}

	std::string identityHex(int seed) {
		Rrcp::Bytes id;
		for (int i = 0; i < 16; i++) {
			id.push_back((uint8_t)(seed + i));
		}
		return Rrcp::bytesToHex(id);
	}

	Rrcp::PosixFs fs;

	struct SimpleNode {
		std::unique_ptr<RrcpTest::TempDir> base;
		std::unique_ptr<Rrcp::Spool> spool;
		std::unique_ptr<Rrcp::SyncIndex> index;
		std::unique_ptr<Rrcp::SyncEngine> engine;
		std::unique_ptr<Rrcp::ShareAuthority> authority;
		std::map<std::string, Rrcp::ShareMount> mounts;
		std::map<std::string, Rrcp::Handler> handlers;
		std::unique_ptr<Rrcp::SharePolicy> policy;
		std::unique_ptr<Rrcp::Dispatcher> dispatcher;
		std::unique_ptr<Rrcp::Exchange> exchange;
		std::string identityHash;

		SimpleNode(const std::string& name, const std::string& hashHex) : identityHash(hashHex) {
			SALT.clear();
			(void)Rrcp::hexToBytes(
				"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", SALT
			);
			base = std::unique_ptr<RrcpTest::TempDir>(new RrcpTest::TempDir());
			spool = std::unique_ptr<Rrcp::Spool>(
				new Rrcp::Spool(&fs, Rrcp::joinPath(base->path(), "spool-" + name))
			);
			std::string shareRoot = Rrcp::joinPath(base->path(), "share-" + name);
			fs.mkdirs(shareRoot);
			index = std::unique_ptr<Rrcp::SyncIndex>(
				new Rrcp::SyncIndex("notes", shareRoot, name)
			);
			engine = std::unique_ptr<Rrcp::SyncEngine>(
				new Rrcp::SyncEngine(*index, shareRoot, &fs, NOW)
			);
			authority = std::unique_ptr<Rrcp::ShareAuthority>(
				new Rrcp::ShareAuthority("notes", ownerKey(), ownerHash(), SALT)
			);
			mounts["notes"] = Rrcp::ShareMount{ engine.get(), authority.get(), "" };
			policy = std::unique_ptr<Rrcp::SharePolicy>(
				new Rrcp::SharePolicy(ownerHash(), SALT, ownerPub())
			);
			handlers = Rrcp::buildHandlers(mounts, *spool, identityHash, Rrcp::DEFAULT_TTL, NOW);
			dispatcher = std::unique_ptr<Rrcp::Dispatcher>(
				new Rrcp::Dispatcher(spool.get(), policy.get(), handlers, NOW)
			);
			exchange = std::unique_ptr<Rrcp::Exchange>(new Rrcp::Exchange(
				*spool, dispatcher.get(), { identityHash }, "z", -1, NOW
			));
		}

		void edit(const std::string& path, const Rrcp::Bytes& text) {
			std::string full = Rrcp::joinPath(engine->root(), path);
			fs.mkdirs(RrcpTest::parentOf(full));
			fs.writeFile(full, text);
			struct ::utimbuf ut;
			ut.actime = T0;
			ut.modtime = T0;
			::utime(full.c_str(), &ut);
			engine->scan();
		}

		std::string stick() {
			std::string path = Rrcp::joinPath(base->path(), "stick");
			fs.mkdirs(path);
			return path;
		}
	};

	std::unique_ptr<SimpleNode> alice;
	std::unique_ptr<SimpleNode> bob;

	Rrcp::Envelope envelope(
		const std::string& dstHex,
		const std::string& cmd = "sync-manifest",
		const Rrcp::Bytes& payload = {},
		const std::string& grade = "A",
		const std::map<std::string, std::string>& overrides = {}
	) {
		std::map<std::string, std::string> fields;
		fields["v"] = "1";
		fields["id"] = Rrcp::randomJobId();
		fields["grade"] = grade;
		fields["src"] = identityHex(1);
		fields["dst"] = dstHex;
		fields["created"] = std::to_string(NOW);
		fields["ttl"] = "604800";
		fields["cmd"] = cmd;
		fields["args"] = "share=notes";
		fields["cap"] = "x";
		for (const auto& entry : overrides) {
			fields[entry.first] = entry.second;
		}
		return Rrcp::Envelope(fields, payload);
	}

	std::vector<std::string> listDir(const std::string& path) {
		std::vector<std::string> names = fs.listDir(path);
		std::sort(names.begin(), names.end());
		return names;
	}

}

void setUp(void) {
	alice.reset();
	bob.reset();
}
void tearDown(void) {
	alice.reset();
	bob.reset();
}

void test_bidirectional_convergence_via_stick(void) {
	alice = std::unique_ptr<SimpleNode>(new SimpleNode("alice", identityHex(1)));
	bob = std::unique_ptr<SimpleNode>(new SimpleNode("bob", identityHex(4)));
	alice->edit("gear/anchor-watch.md", RrcpTest::bytesOf("alice note"));
	bob->edit("logbook/day-1.md", RrcpTest::bytesOf("bob note"));

	// both sides announce their manifests before the first trip, as the
	// daemon loop would on its scan interval
	alice->spool->enqueue(Rrcp::manifestEnvelope(
		*alice->engine, *alice->authority, alice->identityHash, bob->identityHash,
		Rrcp::DEFAULT_TTL, NOW
	));
	bob->spool->enqueue(Rrcp::manifestEnvelope(
		*bob->engine, *bob->authority, bob->identityHash, alice->identityHash,
		Rrcp::DEFAULT_TTL, NOW
	));

	std::string mount = alice->stick();
	bool movedAny = false;
	for (int round = 0; round < 20; round++) {
		auto [unloadedA, loadedA] = alice->exchange->sync(mount);
		auto [unloadedB, loadedB] = bob->exchange->sync(mount);
		size_t moved =
			unloadedA.ingested.size() + loadedA.loaded.size() +
			unloadedB.ingested.size() + loadedB.loaded.size();
		if (moved) {
			movedAny = true;
		}
		if (!moved) {
			break;
		}
	}
	TEST_ASSERT_TRUE(movedAny);
	for (SimpleNode* node : { alice.get(), bob.get() }) {
		TEST_ASSERT_EQUAL_INT(1, node->index->entries.count("gear/anchor-watch.md"));
		TEST_ASSERT_EQUAL_INT(1, node->index->entries.count("logbook/day-1.md"));
		Rrcp::Bytes a = fs.readFile(Rrcp::joinPath(node->engine->root(), "gear/anchor-watch.md"));
		Rrcp::Bytes b = fs.readFile(Rrcp::joinPath(node->engine->root(), "logbook/day-1.md"));
		TEST_ASSERT_EQUAL_HEX8_ARRAY("alice note", a.data(), 10);
		TEST_ASSERT_EQUAL_HEX8_ARRAY("bob note", b.data(), 8);
	}
	TEST_ASSERT_TRUE(
		alice->index->entries["gear/anchor-watch.md"].ver ==
		bob->index->entries["gear/anchor-watch.md"].ver
	);

	// quiescence: another courier visit moves nothing
	auto [unloaded, loaded] = alice->exchange->sync(mount);
	TEST_ASSERT_EQUAL_INT(0, unloaded.ingested.size());
	TEST_ASSERT_EQUAL_INT(0, loaded.loaded.size());

	// the sneakernet bearer is recorded in the §5 accounting log
	Rrcp::Bytes log = fs.readFile(Rrcp::joinPath(
		Rrcp::joinPath(bob->spool->root(), "state"), "xferlog"));
	std::string text(log.begin(), log.end());
	TEST_ASSERT_NOT_NULL(std::strstr(text.c_str(), " sneakernet "));
}

void test_duplicate_remount_deduplicated(void) {
	alice = std::unique_ptr<SimpleNode>(new SimpleNode("alice", identityHex(1)));
	bob = std::unique_ptr<SimpleNode>(new SimpleNode("bob", identityHex(4)));
	alice->edit("gear/anchor-watch.md", RrcpTest::bytesOf("alice note"));
	alice->spool->enqueue(Rrcp::manifestEnvelope(
		*alice->engine, *alice->authority, alice->identityHash, bob->identityHash,
		Rrcp::DEFAULT_TTL, NOW
	));
	std::string mount = alice->stick();
	alice->exchange->sync(mount);
	std::string carriedName = listDir(Rrcp::sneakernetInDir(mount))[0];
	Rrcp::Bytes carried = fs.readFile(Rrcp::joinPath(Rrcp::sneakernetInDir(mount), carriedName));

	Rrcp::UnloadResult first;
	Rrcp::LoadResult ignore;
	std::tie(first, ignore) = bob->exchange->sync(mount);
	TEST_ASSERT_EQUAL_INT(1, first.receipts.size());
	TEST_ASSERT_EQUAL_STRING("delivered", first.receipts[0].status.c_str());
	// a manifest only triggers a pull; the path lands via its delta
	TEST_ASSERT_EQUAL_STRING("sync-manifest", first.receipts[0].cmd.c_str());

	// the courier re-inserts the same stick at bob before departing:
	// replay protection consumes the envelope as a duplicate
	fs.writeFile(Rrcp::joinPath(Rrcp::sneakernetInDir(mount), carriedName), carried);
	Rrcp::UnloadResult second;
	std::tie(second, ignore) = bob->exchange->sync(mount);
	TEST_ASSERT_EQUAL_INT(1, second.receipts.size());
	TEST_ASSERT_EQUAL_STRING("duplicate", second.receipts[0].status.c_str());
}

void test_custody_retained_until_return_trip(void) {
	alice = std::unique_ptr<SimpleNode>(new SimpleNode("alice", identityHex(1)));
	bob = std::unique_ptr<SimpleNode>(new SimpleNode("bob", identityHex(4)));
	Rrcp::Envelope job = envelope(
		bob->identityHash, "sync-delta", RrcpTest::bytesOf("delta"), "G",
		{ { "flags", "custody" } }
	);
	alice->spool->enqueue(job);

	std::string mount = alice->stick();
	Rrcp::UnloadResult ignored;
	Rrcp::LoadResult loaded;
	std::tie(ignored, loaded) = alice->exchange->sync(mount);
	TEST_ASSERT_EQUAL_INT(1, loaded.loaded.size());
	TEST_ASSERT_EQUAL_STRING(job.id().c_str(), loaded.loaded[0].c_str());
	TEST_ASSERT_EQUAL_INT(1, loaded.custody.size());
	TEST_ASSERT_EQUAL_STRING(job.id().c_str(), loaded.custody[0].c_str());
	// custody retention: the local copy waits for the return CCS (§4.2)
	TEST_ASSERT_EQUAL_INT(0, alice->spool->jobs("tx").size());
	TEST_ASSERT_EQUAL_INT(1, listDir(Rrcp::joinPath(alice->spool->root(), "custody")).size());

	bob->exchange->sync(mount);

	// when alice re-queues the identical job (custody retry), bob's
	// ingest ledger on the stick prevents re-offering it
	alice->spool->enqueue(job);
	Rrcp::LoadResult loaded2;
	std::tie(ignored, loaded2) = alice->exchange->sync(mount);
	TEST_ASSERT_EQUAL_INT(0, loaded2.loaded.size());
	TEST_ASSERT_EQUAL_INT(1, loaded2.skippedLedger);
	TEST_ASSERT_EQUAL_INT(0, listDir(Rrcp::sneakernetInDir(mount)).size());
}

void test_eta_skips_jobs_expiring_in_transit(void) {
	// the relay itself is a third island; jobs addressed to bob are
	// down-route cargo for these policy tests
	RrcpTest::TempDir tmp;
	Rrcp::Spool spool(&fs, Rrcp::joinPath(tmp.path(), "relay-spool"));
	Rrcp::Exchange exchange(spool, nullptr, { identityHex(2) }, "z", -1, NOW);
	Rrcp::Envelope doomed = envelope(identityHex(4), "sync-manifest", {}, "A",
		{ { "ttl", "3600" } });
	spool.enqueue(doomed);
	std::string mount = Rrcp::joinPath(tmp.path(), "stick");
	fs.mkdirs(mount);
	Rrcp::LoadResult result = exchange.load(mount, 7200);
	TEST_ASSERT_EQUAL_INT(0, result.loaded.size());
	TEST_ASSERT_EQUAL_INT(1, result.skippedEta);
	TEST_ASSERT_EQUAL_INT(1, spool.jobs("tx").size());  // untouched for a faster bearer
	// without the ETA the same job loads
	result = exchange.load(mount);
	TEST_ASSERT_EQUAL_INT(1, result.loaded.size());
	TEST_ASSERT_EQUAL_STRING(doomed.id().c_str(), result.loaded[0].c_str());
}

void test_grade_policy_skips_bulk_over_max_grade(void) {
	RrcpTest::TempDir tmp;
	Rrcp::Spool spool(&fs, Rrcp::joinPath(tmp.path(), "relay-spool"));
	Rrcp::Exchange exchange(spool, nullptr, { identityHex(2) }, "G", -1, NOW);
	Rrcp::Envelope bulk = envelope(identityHex(4), "sync-delta", RrcpTest::bytesOf("xxxxxxxxxx"), "W");
	Rrcp::Envelope normal = envelope(identityHex(4), "sync-delta", RrcpTest::bytesOf("y"), "G");
	spool.enqueue(bulk);
	spool.enqueue(normal);
	std::string mount = Rrcp::joinPath(tmp.path(), "stick");
	fs.mkdirs(mount);
	Rrcp::LoadResult result = exchange.load(mount);
	TEST_ASSERT_EQUAL_INT(1, result.loaded.size());
	TEST_ASSERT_EQUAL_STRING(normal.id().c_str(), result.loaded[0].c_str());
	TEST_ASSERT_EQUAL_INT(1, result.skippedGrade);
	TEST_ASSERT_EQUAL_INT(1, spool.jobs("tx").size());
	TEST_ASSERT_EQUAL_STRING(bulk.id().c_str(), spool.jobs("tx")[0].first.id().c_str());
}

void test_budget_skips_jobs_over_media_capacity(void) {
	RrcpTest::TempDir tmp;
	Rrcp::Spool spool(&fs, Rrcp::joinPath(tmp.path(), "relay-spool"));
	Rrcp::Envelope big = envelope(identityHex(4), "sync-delta", Rrcp::Bytes(100, 'x'), "G");
	Rrcp::Envelope small = envelope(identityHex(4), "sync-delta", RrcpTest::bytesOf("ok"), "G");
	spool.enqueue(big);
	spool.enqueue(small);
	// the §4.1 budget covers the whole envelope, header included
	Rrcp::Exchange exchange(spool, nullptr, { identityHex(2) }, "z", small.serialize().size(), NOW);
	std::string mount = Rrcp::joinPath(tmp.path(), "stick");
	fs.mkdirs(mount);
	Rrcp::LoadResult result = exchange.load(mount);
	TEST_ASSERT_EQUAL_INT(1, result.loaded.size());
	TEST_ASSERT_EQUAL_STRING(small.id().c_str(), result.loaded[0].c_str());
	TEST_ASSERT_EQUAL_INT(1, result.skippedBudget);
}

void test_foreign_destination_left_for_later_hop(void) {
	RrcpTest::TempDir tmp;
	Rrcp::Spool spool(&fs, Rrcp::joinPath(tmp.path(), "relay-spool"));
	Rrcp::Exchange exchange(spool, nullptr, { identityHex(2) }, "z", -1, NOW);
	Rrcp::Envelope job = envelope(identityHex(9), "sync-delta", RrcpTest::bytesOf("x"), "G");
	spool.enqueue(job);
	std::string mount = Rrcp::joinPath(tmp.path(), "stick");
	fs.mkdirs(mount);
	Rrcp::UnloadResult ignored;
	Rrcp::LoadResult loaded;
	std::tie(ignored, loaded) = exchange.sync(mount);
	TEST_ASSERT_EQUAL_INT(1, loaded.loaded.size());
	TEST_ASSERT_EQUAL_STRING(job.id().c_str(), loaded.loaded[0].c_str());
	// not addressed to this relay: the unload leaves it riding the stick
	std::vector<std::string> riding = listDir(Rrcp::sneakernetInDir(mount));
	TEST_ASSERT_EQUAL_INT(1, riding.size());
	TEST_ASSERT_EQUAL_STRING(job.filename().c_str(), riding[0].c_str());
}

void test_expired_media_job_deleted(void) {
	RrcpTest::TempDir tmp;
	Rrcp::Spool spool(&fs, Rrcp::joinPath(tmp.path(), "relay-spool"));
	Rrcp::Exchange exchange(spool, nullptr, { identityHex(2) }, "z", -1, NOW);
	std::string mount = Rrcp::joinPath(tmp.path(), "stick");
	Rrcp::Envelope stale = envelope(identityHex(4), "sync-manifest", {}, "A",
		{ { "created", std::to_string(T0 - 100) }, { "ttl", "50" } });
	fs.mkdirs(Rrcp::sneakernetInDir(mount));
	fs.writeFile(
		Rrcp::joinPath(Rrcp::sneakernetInDir(mount), stale.filename()), stale.serialize()
	);
	Rrcp::LoadResult result = exchange.load(mount);
	TEST_ASSERT_EQUAL_INT(1, result.expired);
	TEST_ASSERT_EQUAL_INT(0, listDir(Rrcp::sneakernetInDir(mount)).size());
}

void test_junk_consumed_and_valid_neighbors_ingested(void) {
	RrcpTest::TempDir tmp;
	Rrcp::Spool spool(&fs, Rrcp::joinPath(tmp.path(), "spool"));
	Rrcp::Exchange exchange(spool, nullptr, { identityHex(4) }, "z", -1, NOW);
	std::string mount = Rrcp::joinPath(tmp.path(), "stick");
	fs.mkdirs(Rrcp::sneakernetInDir(mount));
	fs.writeFile(
		Rrcp::joinPath(Rrcp::sneakernetInDir(mount), "garbage.rrcp"),
		RrcpTest::bytesOf("this is not an envelope\n\nat all")
	);
	// a stray non-envelope file is ignored, not consumed
	fs.writeFile(
		Rrcp::joinPath(Rrcp::sneakernetInDir(mount), "README.txt"),
		RrcpTest::bytesOf("courier notes")
	);
	Rrcp::Envelope good = envelope(identityHex(4));
	fs.writeFile(
		Rrcp::joinPath(Rrcp::sneakernetInDir(mount), good.filename()), good.serialize()
	);

	Rrcp::UnloadResult result = exchange.unload(mount);
	TEST_ASSERT_EQUAL_INT(1, result.junk);
	TEST_ASSERT_EQUAL_INT(1, result.ingested.size());
	TEST_ASSERT_EQUAL_STRING(good.id().c_str(), result.ingested[0].c_str());
	std::vector<std::string> remaining = listDir(Rrcp::sneakernetInDir(mount));
	TEST_ASSERT_EQUAL_INT(1, remaining.size());
	TEST_ASSERT_EQUAL_STRING("README.txt", remaining[0].c_str());
	TEST_ASSERT_EQUAL_INT(1, spool.jobs("rx").size());
	TEST_ASSERT_EQUAL_STRING(good.id().c_str(), spool.jobs("rx")[0].first.id().c_str());
	// the ingest ledger records the digest of the carried bytes
	Rrcp::Bytes wire = good.serialize();
	std::string marker = Rrcp::bytesToHex(Rrcp::sha256(wire));
	TEST_ASSERT_TRUE(fs.isFile(Rrcp::joinPath(Rrcp::sneakernetLedgerDir(mount), marker)));
}

int main(void) {
	UNITY_BEGIN();
	RUN_TEST(test_bidirectional_convergence_via_stick);
	RUN_TEST(test_duplicate_remount_deduplicated);
	RUN_TEST(test_custody_retained_until_return_trip);
	RUN_TEST(test_eta_skips_jobs_expiring_in_transit);
	RUN_TEST(test_grade_policy_skips_bulk_over_max_grade);
	RUN_TEST(test_budget_skips_jobs_over_media_capacity);
	RUN_TEST(test_foreign_destination_left_for_later_hop);
	RUN_TEST(test_expired_media_job_deleted);
	RUN_TEST(test_junk_consumed_and_valid_neighbors_ingested);
	return UNITY_END();
}
