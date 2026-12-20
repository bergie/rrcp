/*
 * RRCP C++ port — out-of-band provisioning pair (§9.4). Mirrors the
 * canonical Python tests/test_provisioning.py: resolution order (state
 * files win over CLI arguments), the absent-file fallback to the local
 * identity, the fail-closed empty-anchors state, and multi-anchor
 * policies.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "unity.h"

#include "TestUtil.h"

#include "Rrcp/Provisioning.h"

namespace {

	Rrcp::Bytes SALT;
	Rrcp::PosixFs fs;

	Rrcp::Bytes saltValue() {
		if (SALT.empty()) {
			(void)Rrcp::hexToBytes(
				"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", SALT
			);
		}
		return SALT;
	}

	Rrcp::Bytes anchor(int seed) {
		Rrcp::Bytes out;
		for (int i = 0; i < 16; i++) {
			out.push_back((uint8_t)(seed + i));
		}
		return out;
	}

}

void setUp(void) {}
void tearDown(void) {}

void test_round_trips(void) {
	RrcpTest::TempDir tmp;
	Rrcp::writeAnchors(fs, tmp.path(), { anchor(1), anchor(4) });
	Rrcp::writeSalt(fs, tmp.path(), saltValue());
	std::optional<std::vector<Rrcp::Bytes>> anchors = Rrcp::loadAnchors(fs, tmp.path());
	TEST_ASSERT_TRUE(anchors.has_value());
	TEST_ASSERT_EQUAL_INT(2, anchors->size());
	TEST_ASSERT_EQUAL_HEX8_ARRAY(anchor(1).data(), (*anchors)[0].data(), 16);
	TEST_ASSERT_EQUAL_HEX8_ARRAY(anchor(4).data(), (*anchors)[1].data(), 16);
	std::optional<Rrcp::Bytes> salt = Rrcp::loadSalt(fs, tmp.path());
	TEST_ASSERT_TRUE(salt.has_value());
	TEST_ASSERT_EQUAL_HEX8_ARRAY(saltValue().data(), salt->data(), 32);
}

void test_absent_files(void) {
	RrcpTest::TempDir tmp;
	TEST_ASSERT_FALSE(Rrcp::loadAnchors(fs, tmp.path()).has_value());
	TEST_ASSERT_FALSE(Rrcp::loadSalt(fs, tmp.path()).has_value());
}

void test_malformed_files_rejected(void) {
	RrcpTest::TempDir tmp;
	// a malformed line is a provisioning-time operator error (§9.4),
	// not network input — write raw junk text
	fs.mkdirs(Rrcp::joinPath(tmp.path(), "state"));
	fs.writeFile(Rrcp::anchorsPath(tmp.path()), RrcpTest::bytesOf("not-a-hash\n"));
	TEST_ASSERT_THROW_RRCP(Rrcp::loadAnchors(fs, tmp.path()));
	fs.writeFile(Rrcp::saltPath(tmp.path()), RrcpTest::bytesOf("zz\n"));
	TEST_ASSERT_THROW_RRCP(Rrcp::loadSalt(fs, tmp.path()));
}

void test_policy_from_spool_prefers_files(void) {
	RrcpTest::TempDir tmp;
	// provision a DIFFERENT salt than the CLI fallback: the file wins
	Rrcp::Bytes fileSalt(32, 0xaa);
	Rrcp::writeAnchors(fs, tmp.path(), { anchor(1) });
	Rrcp::writeSalt(fs, tmp.path(), fileSalt);
	Rrcp::SharePolicy policy = Rrcp::policyFromSpool(fs, tmp.path(), anchor(9), saltValue());
	TEST_ASSERT_EQUAL_HEX8_ARRAY(fileSalt.data(), policy.salt().data(), 32);
}

void test_absent_anchors_fall_back_to_local_identity(void) {
	RrcpTest::TempDir tmp;
	Rrcp::SharePolicy policy = Rrcp::policyFromSpool(fs, tmp.path(), Rrcp::Bytes(), Rrcp::Bytes(), {}, anchor(9));
	TEST_ASSERT_EQUAL_INT(1, policy.anchors().size());
	TEST_ASSERT_EQUAL_HEX8_ARRAY(anchor(9).data(), policy.anchors()[0].data(), 16);
	// the CLI owner hash wins over the identity fallback when given
	Rrcp::SharePolicy ownerPolicy =
		Rrcp::policyFromSpool(fs, tmp.path(), anchor(1), Rrcp::Bytes(), {}, anchor(9));
	TEST_ASSERT_EQUAL_HEX8_ARRAY(anchor(1).data(), ownerPolicy.anchors()[0].data(), 16);
}

void test_empty_anchors_fail_closed(void) {
	RrcpTest::TempDir tmp;
	Rrcp::writeAnchors(fs, tmp.path(), {});
	Rrcp::SharePolicy policy = Rrcp::policyFromSpool(fs, tmp.path());
	TEST_ASSERT_EQUAL_INT(0, policy.anchors().size());
	// every authorize fails closed, even with a syntactically valid cap
	TEST_ASSERT_THROW_RRCP(policy.authorize("sync-delta", "anything", anchor(3), "notes"));
}

int main(void) {
	UNITY_BEGIN();
	RUN_TEST(test_round_trips);
	RUN_TEST(test_absent_files);
	RUN_TEST(test_malformed_files_rejected);
	RUN_TEST(test_policy_from_spool_prefers_files);
	RUN_TEST(test_absent_anchors_fall_back_to_local_identity);
	RUN_TEST(test_empty_anchors_fail_closed);
	return UNITY_END();
}
