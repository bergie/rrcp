/*
 * Spool directory architecture — SPEC.md §2, §4.2, §5, §8. Mirrors the
 * canonical Python tests/test_spool.py.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "unity.h"

#include <utime.h>

#include <memory>

#include "TestUtil.h"

using Rrcp::Envelope;
using Rrcp::Spool;

static std::unique_ptr<RrcpTest::TempDir> temp;
static Rrcp::PosixFs fs;

void setUp(void) { temp = std::make_unique<RrcpTest::TempDir>(); }
void tearDown(void) { temp.reset(); }

static Envelope makeJob(const char* id, const char* grade, const char* created) {
	auto fields = RrcpTest::baseFields();
	fields["id"] = id;
	fields["grade"] = grade;
	fields["created"] = created;
	return Envelope(fields, Rrcp::Bytes());
}

static void test_creates_directory_tree(void) {
	Spool spool(&fs, temp->path());
	for (const char* name : { "tmp", "tx", "custody", "rx", "seen", "state" }) {
		TEST_ASSERT_TRUE(fs.exists(Rrcp::joinPath(temp->path(), name)));
	}
}

static void test_enqueue_and_jobs_priority_fifo(void) {
	Spool spool(&fs, temp->path());
	// Enqueue out of order; lexicographical filename order must yield
	// priority-then-FIFO (§2.1).
	spool.enqueue(makeJob("aaaa0001", "W", "00000100"));
	spool.enqueue(makeJob("aaaa0002", "G", "00000100"));
	spool.enqueue(makeJob("aaaa0003", "0", "00000100"));
	spool.enqueue(makeJob("aaaa0004", "G", "00000099"));  // same grade, older ts

	auto jobs = spool.jobs("tx");
	TEST_ASSERT_EQUAL_UINT32(4, jobs.size());
	TEST_ASSERT_EQUAL_STRING("aaaa0003", jobs[0].first.id().c_str());  // 0
	TEST_ASSERT_EQUAL_STRING("aaaa0004", jobs[1].first.id().c_str());  // G, older
	TEST_ASSERT_EQUAL_STRING("aaaa0002", jobs[2].first.id().c_str());  // G
	TEST_ASSERT_EQUAL_STRING("aaaa0001", jobs[3].first.id().c_str());  // W
}

static void test_enqueue_duplicate_rejected(void) {
	Spool spool(&fs, temp->path());
	spool.enqueue(makeJob("bbbb0001", "G", "00000100"));
	TEST_ASSERT_THROW_RRCP(spool.enqueue(makeJob("bbbb0001", "G", "00000100")));
}

static void test_jobs_rejects_non_queue(void) {
	Spool spool(&fs, temp->path());
	TEST_ASSERT_THROW_RRCP(spool.jobs("seen"));
	TEST_ASSERT_THROW_RRCP(spool.jobs("nope"));
}

static void test_purge_expired(void) {
	Spool spool(&fs, temp->path());
	Envelope keeper = makeJob("cccc0001", "G", "00000100");  // + 3628800 ttl
	Envelope stale = makeJob("cccc0002", "G", "00000001");
	spool.enqueue(keeper);
	spool.enqueue(stale);

	auto expired = spool.purgeExpired((uint32_t)(1 + 3628800 + 1));
	TEST_ASSERT_EQUAL_UINT32(1, expired.size());
	TEST_ASSERT_EQUAL_STRING("cccc0002", expired[0].id().c_str());
	TEST_ASSERT_EQUAL_UINT32(1, spool.jobs("tx").size());
}

static void test_custody_transitions(void) {
	Spool spool(&fs, temp->path());
	Envelope job = makeJob("dddd0001", "G", "00000100");
	spool.enqueue(job);

	// §4.2: after transmission, tx/ -> custody/.
	std::string custody_path = spool.toCustody(job);
	TEST_ASSERT_EQUAL_UINT32(0, spool.jobs("tx").size());
	TEST_ASSERT_EQUAL_UINT32(1, spool.jobs("custody").size());

	// Unacknowledged custody past the timeout retries back into tx/.
	auto retried = spool.retryStaleCustody((uint32_t)fs.mtime(custody_path) + 301, 300);
	TEST_ASSERT_EQUAL_UINT32(1, retried.size());
	TEST_ASSERT_EQUAL_UINT32(1, spool.jobs("tx").size());
	TEST_ASSERT_EQUAL_UINT32(1, spool.jobs("custody").size());

	// CCS accepted clears the custody copy (§4.2).
	auto removed = spool.clearCustody({ "dddd0001" });
	TEST_ASSERT_EQUAL_UINT32(1, removed.size());
	TEST_ASSERT_EQUAL_STRING("dddd0001", removed[0].c_str());
	TEST_ASSERT_EQUAL_UINT32(0, spool.jobs("custody").size());
	// The retried tx/ copy is untouched by the CCS clear.
	TEST_ASSERT_EQUAL_UINT32(1, spool.jobs("tx").size());
}

static void test_custody_missing_job(void) {
	Spool spool(&fs, temp->path());
	Envelope job = makeJob("dddd0002", "G", "00000100");
	TEST_ASSERT_THROW_RRCP(spool.toCustody(job));
	TEST_ASSERT_THROW_RRCP(spool.retryFromCustody(job));
}

static void test_retry_from_custody_noop_when_queued(void) {
	Spool spool(&fs, temp->path());
	Envelope job = makeJob("dddd0003", "G", "00000100");
	spool.enqueue(job);
	spool.toCustody(job);
	// Already back in tx/ (e.g. a prior retry): a second retry is a no-op
	// returning the existing path.
	std::string tx_path = spool.retryFromCustody(job);
	TEST_ASSERT_EQUAL_UINT32(1, spool.jobs("tx").size());
	TEST_ASSERT_EQUAL_STRING("G-00000064-dddd0003.rrcp", tx_path.substr(tx_path.size() - 24).c_str());
}

static void test_receive_and_seen_dedup(void) {
	Spool spool(&fs, temp->path());
	Envelope job = makeJob("eeee0001", "G", "00000100");
	job.payload = Rrcp::Bytes{ 0x0a, 0x0b, 0x0c };
	Rrcp::Bytes wire = job.serialize();

	Envelope received = spool.receive(wire);
	TEST_ASSERT_EQUAL_STRING("eeee0001", received.id().c_str());
	TEST_ASSERT_EQUAL_UINT32(1, spool.jobs("rx").size());

	// §5 replay markers.
	std::string digest = received.sha256Hex();
	TEST_ASSERT_FALSE(spool.hasSeen(digest));
	spool.markSeen(digest);
	TEST_ASSERT_TRUE(spool.hasSeen(digest));

	// The alternative <src>-<id> form (§5).
	std::string alt = received.fields["src"] + "-" + received.id();
	TEST_ASSERT_FALSE(spool.hasSeen(alt));
	spool.markSeen(alt);
	TEST_ASSERT_TRUE(spool.hasSeen(alt));
}

static void test_receive_rejects_oversized(void) {
	Spool spool(&fs, temp->path());
	Rrcp::Bytes huge(Rrcp::MAX_ENVELOPE_BYTES + 1, 0x41);
	TEST_ASSERT_THROW_RRCP(spool.receive(huge));
	TEST_ASSERT_EQUAL_UINT32(0, spool.jobs("rx").size());
}

static void test_receive_rejects_corrupt(void) {
	Spool spool(&fs, temp->path());
	Envelope job = makeJob("eeee0002", "G", "00000100");
	job.payload = Rrcp::Bytes{ 0x01, 0x02 };
	Rrcp::Bytes wire = job.serialize();
	wire.back() ^= 0xff;
	TEST_ASSERT_THROW_RRCP(spool.receive(wire));
	TEST_ASSERT_EQUAL_UINT32(0, spool.jobs("rx").size());
}

static void test_prune_seen(void) {
	Spool spool(&fs, temp->path());
	spool.markSeen(std::string(64, 'a'));
	spool.markSeen(std::string(64, 'b'));
	// Backdate one marker's mtime beyond the horizon.
	std::string old_path = Rrcp::joinPath(Rrcp::joinPath(temp->path(), "seen"), std::string(64, 'a'));
	time_t backdated = time(nullptr) - (Rrcp::SEEN_HORIZON_SECONDS + 100);
	struct utimbuf times;
	times.actime = backdated;
	times.modtime = backdated;
	TEST_ASSERT_EQUAL(0, utime(old_path.c_str(), &times));

	auto removed = spool.pruneSeen(time(nullptr));
	TEST_ASSERT_EQUAL_UINT32(1, removed.size());
	TEST_ASSERT_EQUAL_STRING(std::string(64, 'a').c_str(), removed[0].c_str());
	TEST_ASSERT_TRUE(spool.hasSeen(std::string(64, 'b')));
}

static void test_seen_marker_validation(void) {
	Spool spool(&fs, temp->path());
	TEST_ASSERT_THROW_RRCP(spool.hasSeen("../escape"));
	TEST_ASSERT_THROW_RRCP(spool.hasSeen("zz"));
	TEST_ASSERT_THROW_RRCP(spool.markSeen("nothex"));
}

static void test_fixture_receive(void) {
	// The Python-generated envelope fixture ingests cleanly through the
	// full receive path (§4.3 sneakernet-equivalent).
	Spool spool(&fs, temp->path());
	Rrcp::Bytes fixture = RrcpTest::readFixture("envelope-delta.rrcp");
	Envelope received = spool.receive(fixture);
	TEST_ASSERT_EQUAL_STRING("019a4f12", received.id().c_str());
	TEST_ASSERT_TRUE(received.hasFlag("custody"));
	TEST_ASSERT_EQUAL_UINT32(1, spool.jobs("rx").size());
}

int main(void) {
	UNITY_BEGIN();
	RUN_TEST(test_creates_directory_tree);
	RUN_TEST(test_enqueue_and_jobs_priority_fifo);
	RUN_TEST(test_enqueue_duplicate_rejected);
	RUN_TEST(test_jobs_rejects_non_queue);
	RUN_TEST(test_purge_expired);
	RUN_TEST(test_custody_transitions);
	RUN_TEST(test_custody_missing_job);
	RUN_TEST(test_retry_from_custody_noop_when_queued);
	RUN_TEST(test_receive_and_seen_dedup);
	RUN_TEST(test_receive_rejects_oversized);
	RUN_TEST(test_receive_rejects_corrupt);
	RUN_TEST(test_prune_seen);
	RUN_TEST(test_seen_marker_validation);
	RUN_TEST(test_fixture_receive);
	return UNITY_END();
}
