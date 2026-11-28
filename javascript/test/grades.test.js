import assert from "node:assert/strict";
import test from "node:test";

import {
  gradeKey,
  isEligible,
  isValidGrade,
  STANDARD_GRADES,
} from "../src/grades.js";

test("standard grades match spec classes", () => {
  assert.deepEqual(STANDARD_GRADES, {
    0: "Flash",
    A: "Priority",
    G: "Normal",
    W: "Bulk",
  });
});

test("accepts ASCII alphanumeric grades", () => {
  for (const grade of ["0", "9", "A", "Z", "a", "z"]) {
    assert.equal(isValidGrade(grade), true, grade);
  }
});

test("rejects reserved ASCII ranges and non-characters", () => {
  // Punctuation code points between the alphanumeric ranges are not valid
  // grades; neither are multi-character or non-string values.
  for (const grade of [":", "@", "[", "_", "`", "{", "", "zz", "G ", 0, null]) {
    assert.equal(
      isValidGrade(/** @type {any} */ (grade)),
      false,
      String(grade),
    );
  }
});

test("gradeKey orders by ASCII code point", () => {
  const ordered = ["0", "9", "A", "G", "W", "Z", "a", "z"];
  const keys = ordered.map((grade) => gradeKey(grade));
  assert.deepEqual(
    keys,
    [...keys].sort((a, b) => a - b),
  );
  assert.deepEqual(
    ordered,
    [...ordered].sort((a, b) => gradeKey(a) - gradeKey(b)),
  );
});

test("gradeKey rejects invalid grade", () => {
  assert.throws(() => gradeKey(":"), RangeError);
});

test("eligibility against link max grade", () => {
  // A grade-0 job fits every bearer; a G job does not fit an A link.
  assert.equal(isEligible("0", "A"), true);
  assert.equal(isEligible("A", "A"), true);
  assert.equal(isEligible("G", "A"), false);
  assert.equal(isEligible("W", "z"), true);
  assert.equal(isEligible("0", "0"), true);
  assert.equal(isEligible("A", "0"), false);
});
