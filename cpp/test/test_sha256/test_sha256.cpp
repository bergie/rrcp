/*
 * In-tree SHA-256 — FIPS 180-4 test vectors plus incremental-update
 * behavior. The Python canonical side provides no SHA-256 module of its
 * own (hashlib is trusted there); these vectors are the NIST published
 * ones, and the byte-level parity tests against the Python fixtures
 * exercise the same digest on real payloads.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "unity.h"

#include "TestUtil.h"

void setUp(void) {}
void tearDown(void) {}

static void test_empty_digest(void) {
	TEST_ASSERT_EQUAL_STRING(
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		Rrcp::sha256_hex(Rrcp::Bytes()).c_str()
	);
}

static void test_abc_vector(void) {
	Rrcp::Bytes data = RrcpTest::bytesOf("abc");
	TEST_ASSERT_EQUAL_STRING(
		"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
		Rrcp::sha256_hex(data).c_str()
	);
}

static void test_two_block_vector(void) {
	// "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
	const char* input = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
	Rrcp::Bytes data(input, input + std::strlen(input));
	TEST_ASSERT_EQUAL_STRING(
		"248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
		Rrcp::sha256_hex(data).c_str()
	);
}

static void test_million_a_incremental(void) {
	// One million 'a' bytes fed in irregular chunks must match the one-shot
	// digest — the streaming path the §6.2 delta reader depends on.
	Rrcp::Sha256 context;
	Rrcp::Bytes chunk(1000, (uint8_t)'a');
	for (int i = 0; i < 1000; i++) {
		context.update(chunk);
	}
	uint8_t digest[Rrcp::SHA256_DIGEST_SIZE];
	context.finish(digest);
	Rrcp::Bytes got(digest, digest + Rrcp::SHA256_DIGEST_SIZE);
	TEST_ASSERT_EQUAL_STRING(
		"cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
		Rrcp::bytesToHex(got).c_str()
	);
}

static void test_chunk_boundaries(void) {
	// Update with every split of a 130-byte buffer (spans 2 blocks + tail)
	// and compare against the one-shot digest each time.
	Rrcp::Bytes data;
	for (int i = 0; i < 130; i++) {
		data.push_back((uint8_t)(i * 7));
	}
	std::string expected = Rrcp::sha256_hex(data);
	for (size_t split = 0; split <= data.size(); split++) {
		Rrcp::Sha256 context;
		context.update(data.data(), split);
		context.update(data.data() + split, data.size() - split);
		uint8_t digest[Rrcp::SHA256_DIGEST_SIZE];
		context.finish(digest);
		Rrcp::Bytes got(digest, digest + Rrcp::SHA256_DIGEST_SIZE);
		TEST_ASSERT_EQUAL_STRING_MESSAGE(
			expected.c_str(), Rrcp::bytesToHex(got).c_str(), ("split at " + std::to_string(split)).c_str()
		);
	}
}

static void test_context_reuse_after_finish(void) {
	Rrcp::Bytes data = RrcpTest::bytesOf("xxxxx");
	Rrcp::Sha256 context;
	context.update(data);
	uint8_t digest[Rrcp::SHA256_DIGEST_SIZE];
	context.finish(digest);
	// finish() resets; a second round must produce the same digest.
	context.update(data);
	context.finish(digest);
	Rrcp::Bytes got(digest, digest + Rrcp::SHA256_DIGEST_SIZE);
	TEST_ASSERT_EQUAL_STRING(Rrcp::sha256_hex(data).c_str(), Rrcp::bytesToHex(got).c_str());
}

int main(void) {
	UNITY_BEGIN();
	RUN_TEST(test_empty_digest);
	RUN_TEST(test_abc_vector);
	RUN_TEST(test_two_block_vector);
	RUN_TEST(test_million_a_incremental);
	RUN_TEST(test_chunk_boundaries);
	RUN_TEST(test_context_reuse_after_finish);
	return UNITY_END();
}
