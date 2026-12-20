/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Priority grades and ordering — SPEC.md §2.1 and §2.2.
 *
 * A grade is a single ASCII character ordered by code point: '0' sorts
 * first (highest priority) and 'z' last (lowest). Because spool filenames
 * start with the grade, plain lexicographical directory sorting yields
 * strict priority-then-FIFO ordering without a separate index.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#pragma once

#include <string>

namespace Rrcp {

	// True when *grade* is a single ASCII alphanumeric character (0-9, A-Z,
	// a-z). The ASCII punctuation ranges between them are reserved.
	bool isValidGrade(const std::string& grade);

	// The sort key for *grade*: lower code points sort first, so sorting
	// over grades yields highest-priority-first ordering. Throws
	// std::invalid_argument on an invalid grade.
	int gradeKey(const std::string& grade);

	// True when a job of *grade* may traverse a link whose policy accepts
	// jobs down to *maxGrade* (SPEC.md §4.1).
	bool isGradeEligible(const std::string& grade, const std::string& maxGrade);

}
