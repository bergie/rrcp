import unittest

from rrcp import STANDARD_GRADES, grade_key, is_eligible, is_valid_grade


class GradeTests(unittest.TestCase):
    def test_standard_grades_match_spec_classes(self):
        self.assertEqual(
            STANDARD_GRADES,
            {"0": "Flash", "A": "Priority", "G": "Normal", "W": "Bulk"},
        )

    def test_accepts_ascii_alphanumeric_grades(self):
        for grade in ("0", "9", "A", "Z", "a", "z"):
            self.assertTrue(is_valid_grade(grade))

    def test_rejects_reserved_ascii_ranges_and_non_characters(self):
        # Punctuation code points between the alphanumeric ranges are not
        # valid grades; neither are multi-character or non-string values.
        for grade in (":", "@", "[", "_", "`", "{", "", "zz", "G ", 0, None):
            self.assertFalse(is_valid_grade(grade))

    def test_grade_key_orders_by_ascii_code_point(self):
        ordered = ("0", "9", "A", "G", "W", "Z", "a", "z")
        keys = [grade_key(grade) for grade in ordered]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(list(ordered), sorted(ordered, key=grade_key))

    def test_grade_key_rejects_invalid_grade(self):
        with self.assertRaises(ValueError):
            grade_key(":")

    def test_eligibility_against_link_max_grade(self):
        # A grade-0 job fits every bearer; a G job does not fit an A link.
        self.assertTrue(is_eligible("0", "A"))
        self.assertTrue(is_eligible("A", "A"))
        self.assertFalse(is_eligible("G", "A"))
        self.assertTrue(is_eligible("W", "z"))
        self.assertTrue(is_eligible("0", "0"))
        self.assertFalse(is_eligible("A", "0"))


if __name__ == "__main__":
    unittest.main()
