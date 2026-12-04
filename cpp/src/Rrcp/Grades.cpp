/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Dedicated to the public domain (CC0 1.0).
 */

#include "Grades.h"

#include "Error.h"

namespace Rrcp {

	bool isValidGrade(const std::string& grade) {
		if (grade.size() != 1) {
			return false;
		}
		char ch = grade[0];
		return (ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z');
	}

	int gradeKey(const std::string& grade) {
		if (!isValidGrade(grade)) {
			throw Error("invalid grade: " + grade);
		}
		return (unsigned char)grade[0];
	}

	bool isGradeEligible(const std::string& grade, const std::string& maxGrade) {
		return gradeKey(grade) <= gradeKey(maxGrade);
	}

}
