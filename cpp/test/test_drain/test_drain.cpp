/*
 * RRCP C++ port — drain fairness (profiles/file-sync §5 grade
 * starvation). Priority-then-FIFO spool order let a steady stream of
 * grade-A traffic (periodic manifests) starve grade-G bulk
 * indefinitely; the drain caps grade-A sends per pass
 * (A_GRADE_BUDGET). drainLocked itself needs a live RNS link, so the
 * policy decision is a pure helper (drainBudgetAllows) — this suite
 * pins it; the loop behavior is pinned at the Python/JS level
 * (test_drain_fairness.py, test/transport-fairness.test.js).
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "unity.h"

#include "TestUtil.h"

#include "Rrcp/Transport.h"

void setUp(void) {}
void tearDown(void) {}

void test_flash_and_bulk_grades_are_never_budgeted(void) {
	TEST_ASSERT_TRUE(Rrcp::drainBudgetAllows("0", Rrcp::A_GRADE_BUDGET + 100));
	TEST_ASSERT_TRUE(Rrcp::drainBudgetAllows("G", Rrcp::A_GRADE_BUDGET + 100));
	TEST_ASSERT_TRUE(Rrcp::drainBudgetAllows("W", Rrcp::A_GRADE_BUDGET + 100));
}

void test_grade_a_is_budgeted(void) {
	TEST_ASSERT_TRUE(Rrcp::drainBudgetAllows("A", 0));
	TEST_ASSERT_TRUE(Rrcp::drainBudgetAllows("A", Rrcp::A_GRADE_BUDGET - 1));
	// at the budget the job waits for the next pass
	TEST_ASSERT_FALSE(Rrcp::drainBudgetAllows("A", Rrcp::A_GRADE_BUDGET));
	TEST_ASSERT_FALSE(Rrcp::drainBudgetAllows("A", Rrcp::A_GRADE_BUDGET + 10));
}

int main(void) {
	RUN_TEST(test_flash_and_bulk_grades_are_never_budgeted);
	RUN_TEST(test_grade_a_is_budgeted);
	return UNITY_END();
}
