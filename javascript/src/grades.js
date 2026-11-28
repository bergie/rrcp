// Priority grades and ordering — SPEC.md §2.1 and §2.2.
//
// A grade is a single ASCII character ordered by code point: `0` sorts
// first (highest priority) and `z` last (lowest). Because spool filenames
// start with the grade, plain lexicographical directory sorting yields
// strict priority-then-FIFO ordering without a separate index.

/**
 * Standard grades and their classes (SPEC.md §2.2).
 *
 * @type {Readonly<Record<string, string>>}
 */
export const STANDARD_GRADES = Object.freeze({
  0: "Flash",
  A: "Priority",
  G: "Normal",
  W: "Bulk",
});

/**
 * Return true if `grade` is a single ASCII alphanumeric character.
 *
 * Grades cover `0-9`, `A-Z`, and `a-z`; the ASCII punctuation ranges
 * between them are reserved.
 *
 * @param {string} grade
 * @returns {boolean}
 */
export function isValidGrade(grade) {
  return (
    typeof grade === "string" && grade.length === 1 && /[0-9A-Za-z]/.test(grade)
  );
}

/**
 * Return the sort key for `grade`. Lower code points sort first, so
 * `Array.prototype.sort()` over grades yields highest-priority-first
 * ordering.
 *
 * @param {string} grade
 * @returns {number}
 */
export function gradeKey(grade) {
  if (!isValidGrade(grade)) {
    throw new RangeError(`invalid grade: ${String(grade)}`);
  }
  return grade.charCodeAt(0);
}

/**
 * Return true when a job of `grade` may traverse a link. A link policy
 * declares the lowest priority (highest code point) a bearer accepts via
 * `maxGrade`; a job is eligible when its grade sorts at or above that
 * limit (SPEC.md §4.1).
 *
 * @param {string} grade
 * @param {string} maxGrade
 * @returns {boolean}
 */
export function isEligible(grade, maxGrade) {
  return gradeKey(grade) <= gradeKey(maxGrade);
}
