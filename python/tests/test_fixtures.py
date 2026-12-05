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
    "paper-delta.lxm",
    "paper-batch.lxm",
    "paper-keys.txt",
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

    def test_cpp_fixture_copies_track_javascript_dir(self):
        """The C++ test suite reads its own fixtures copy — keep in sync."""
        cpp_dir = os.path.normpath(
            os.path.join(FIXTURE_DIR, os.pardir, os.pardir, os.pardir, "cpp", "test", "fixtures")
        )
        self.assertTrue(os.path.isdir(cpp_dir), "cpp fixtures copy missing")
        for name in FIXTURE_FILES:
            with open(os.path.join(FIXTURE_DIR, name), "rb") as committed, open(
                os.path.join(cpp_dir, name), "rb"
            ) as copied:
                self.assertEqual(
                    committed.read(),
                    copied.read(),
                    f"cpp fixture drift in {name}; copy the regenerated fixtures",
                )


if __name__ == "__main__":
    unittest.main()
