import os
import tempfile
import unittest

from scripts.generate_fixtures import FIXTURE_DIR, generate

FIXTURE_FILES = (
    "share-notes.ndb",
    "sync-delta.bin",
    "envelope-delta.rrcp",
    "custody-ccs.rrcp",
    "custody-report.rrcp",
)


class FixtureParityTests(unittest.TestCase):
    def test_committed_fixtures_reproduce_byte_for_byte(self):
        self.assertTrue(
            os.path.isdir(FIXTURE_DIR), "committed fixtures missing; run scripts/generate_fixtures.py"
        )
        with tempfile.TemporaryDirectory() as base:
            generate(base)
            for name in FIXTURE_FILES:
                with open(os.path.join(base, name), "rb") as fresh, open(
                    os.path.join(FIXTURE_DIR, name), "rb"
                ) as committed:
                    self.assertEqual(
                        fresh.read(),
                        committed.read(),
                        f"fixture drift in {name}; regenerate and commit",
                    )


if __name__ == "__main__":
    unittest.main()
