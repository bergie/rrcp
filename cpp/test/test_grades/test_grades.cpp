/*
 * Priority grades and ordering — SPEC.md §2.1, §2.2, §4.1. Mirrors the
 * canonical Python tests/test_grades.py.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "unity.h"

#include "TestUtil.h"

void setUp(void) {}
void tearDown(void) {}

static void test_standard_grades_valid(void) {
	TEST_ASSERT_TRUE(Rrcp::isValidGrade("0"));
	TEST_ASSERT_TRUE(Rrcp::isValidGrade("A"));
	TEST_ASSERT_TRUE(Rrcp::isValidGrade("G"));
	TEST_ASSERT_TRUE(Rrcp::isValidGrade("W"));
	TEST_ASSERT_TRUE(Rrcp::isValidGrade("z"));
}

static void test_invalid_grades(void) {
	TEST_ASSERT_FALSE(Rrcp::isValidGrade(""));
	TEST_ASSERT_FALSE(Rrcp::isValidGrade("GG"));
	TEST_ASSERT_FALSE(Rrcp::isValidGrade("!"));
	TEST_ASSERT_FALSE(Rrcp::isValidGrade("["));
	TEST_ASSERT_FALSE(Rrcp::isValidGrade("`"));
	TEST_ASSERT_FALSE(Rrcp::isValidGrade("{"));
}

static void test_grade_key_sorts_priority_first(void) {
	// '0' (highest priority) sorts before 'G' before 'z'.
	TEST_ASSERT_TRUE(Rrcp::gradeKey("0") < Rrcp::gradeKey("G"));
	TEST_ASSERT_TRUE(Rrcp::gradeKey("G") < Rrcp::gradeKey("z"));
	TEST_ASSERT_THROW_RRCP(Rrcp::gradeKey("!"));
}

static void test_grade_eligibility(void) {
	// §4.1 policy tuple: a job is eligible when grade <= max_grade.
	TEST_ASSERT_TRUE(Rrcp::isGradeEligible("0", "A"));
	TEST_ASSERT_TRUE(Rrcp::isGradeEligible("A", "A"));
	TEST_ASSERT_FALSE(Rrcp::isGradeEligible("G", "A"));
	TEST_ASSERT_TRUE(Rrcp::isGradeEligible("W", "z"));
}

int main(void) {
	UNITY_BEGIN();
	RUN_TEST(test_standard_grades_valid);
	RUN_TEST(test_invalid_grades);
	RUN_TEST(test_grade_key_sorts_priority_first);
	RUN_TEST(test_grade_eligibility);
	return UNITY_END();
}
