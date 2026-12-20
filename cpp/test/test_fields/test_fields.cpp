/*
 * Field token encoding for §6.1 index lines and §6.2 delta headers.
 * Mirrors the canonical Python tests for rrcp/sync/fields.py (quoted
 * values, escapes, real-world note names).
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "unity.h"

#include "TestUtil.h"

using Rrcp::formatFields;
using Rrcp::quoteValue;
using Rrcp::tokenize;

void setUp(void) {}
void tearDown(void) {}

static void test_quote_simple_value_unchanged(void) {
	TEST_ASSERT_EQUAL_STRING("gear/anchor-watch.md", quoteValue("gear/anchor-watch.md").c_str());
	TEST_ASSERT_EQUAL_STRING("42", quoteValue("42").c_str());
}

static void test_quote_empty_value(void) {
	TEST_ASSERT_EQUAL_STRING("\"\"", quoteValue("").c_str());
}

static void test_quote_spaces_and_escapes(void) {
	TEST_ASSERT_EQUAL_STRING("\"My Notes/2026-11-28 Log.md\"", quoteValue("My Notes/2026-11-28 Log.md").c_str());
	TEST_ASSERT_EQUAL_STRING("\"a\\\\b\"", quoteValue("a\\b").c_str());
	TEST_ASSERT_EQUAL_STRING("\"say \\\"hi\\\"\"", quoteValue("say \"hi\"").c_str());
}

static void test_tokenize_unquoted(void) {
	auto pairs = tokenize("path=gear/x.md sha256=ab12 size=42");
	TEST_ASSERT_EQUAL_UINT32(3, pairs.size());
	TEST_ASSERT_EQUAL_STRING("path", pairs[0].first.c_str());
	TEST_ASSERT_EQUAL_STRING("gear/x.md", pairs[0].second.c_str());
	TEST_ASSERT_EQUAL_STRING("size", pairs[2].first.c_str());
	TEST_ASSERT_EQUAL_STRING("42", pairs[2].second.c_str());
}

static void test_tokenize_quoted_with_spaces(void) {
	auto pairs = tokenize("path=\"My Notes/Zettelkästen ✓.md\" mtime=1795679500");
	TEST_ASSERT_EQUAL_UINT32(2, pairs.size());
	TEST_ASSERT_EQUAL_STRING("My Notes/Zettelkästen ✓.md", pairs[0].second.c_str());
}

static void test_tokenize_escapes_round_trip(void) {
	auto pairs = tokenize("path=\"a\\\\b \\\"c\\\"\"");
	TEST_ASSERT_EQUAL_UINT32(1, pairs.size());
	TEST_ASSERT_EQUAL_STRING("a\\b \"c\"", pairs[0].second.c_str());
}

static void test_tokenize_malformed(void) {
	TEST_ASSERT_THROW_RRCP(tokenize("nodelimiter"));
	TEST_ASSERT_THROW_RRCP(tokenize("=novalue"));
	TEST_ASSERT_THROW_RRCP(tokenize("path=\"unterminated"));
}

static void test_format_fields_round_trip(void) {
	std::string line = formatFields({
		{"path", "logbook/2026-11-26.md"},
		{"mtime", "1795679410"},
		{"ver", "tdeck:13,lilleoe:8"},
	});
	auto pairs = tokenize(line);
	TEST_ASSERT_EQUAL_UINT32(3, pairs.size());
	TEST_ASSERT_EQUAL_STRING("logbook/2026-11-26.md", pairs[0].second.c_str());
}

int main(void) {
	UNITY_BEGIN();
	RUN_TEST(test_quote_simple_value_unchanged);
	RUN_TEST(test_quote_empty_value);
	RUN_TEST(test_quote_spaces_and_escapes);
	RUN_TEST(test_tokenize_unquoted);
	RUN_TEST(test_tokenize_quoted_with_spaces);
	RUN_TEST(test_tokenize_escapes_round_trip);
	RUN_TEST(test_tokenize_malformed);
	RUN_TEST(test_format_fields_round_trip);
	return UNITY_END();
}
