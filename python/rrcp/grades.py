"""Priority grades and ordering — SPEC.md §2.1 and §2.2.

A grade is a single ASCII character ordered by code point: ``0`` sorts first
(highest priority) and ``z`` last (lowest). Because spool filenames start
with the grade, plain lexicographical directory sorting yields strict
priority-then-FIFO ordering without a separate index.
"""

#: Standard grades and their classes (SPEC.md §2.2).
STANDARD_GRADES = {
    "0": "Flash",
    "A": "Priority",
    "G": "Normal",
    "W": "Bulk",
}


def is_valid_grade(grade):
    """Return True if *grade* is a single ASCII alphanumeric character.

    Grades cover ``0-9``, ``A-Z``, and ``a-z``; the ASCII punctuation
    ranges between them are reserved.
    """
    if not isinstance(grade, str) or len(grade) != 1:
        return False
    return "0" <= grade <= "9" or "A" <= grade <= "Z" or "a" <= grade <= "z"


def grade_key(grade):
    """Return the sort key for *grade*.

    Lower code points sort first, so ``sorted()`` over grades yields
    highest-priority-first ordering.
    """
    if not is_valid_grade(grade):
        raise ValueError(f"invalid grade: {grade!r}")
    return ord(grade)


def is_eligible(grade, max_grade):
    """Return True when a job of *grade* may traverse a link.

    A link policy declares the lowest priority (highest code point) a
    bearer accepts via ``max_grade``; a job is eligible when its grade
    sorts at or above that limit (SPEC.md §4.1).
    """
    return grade_key(grade) <= grade_key(max_grade)
