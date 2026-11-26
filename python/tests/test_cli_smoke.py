import unittest


class CliSmokeTests(unittest.TestCase):
    def test_help_exits_zero(self):
        from rrcp.cli import main

        with self.assertRaises(SystemExit) as ctx:
            main(["--help"])
        self.assertEqual(ctx.exception.code, 0)

    def test_invalid_peer_hash_rejected(self):
        from rrcp.cli import main

        with self.assertRaises(SystemExit) as ctx:
            main(
                [
                    "--spool", "/tmp/x", "--share", "notes", "--share-root", "/tmp/y",
                    "--node", "n", "--identity", "/tmp/i", "--owner-key", "/tmp/k",
                    "--salt", "00", "--peer", "nothex",
                ]
            )
        self.assertEqual(ctx.exception.code, 2)

    def test_invalid_salt_rejected(self):
        from rrcp.cli import main

        with self.assertRaises(SystemExit) as ctx:
            main(
                [
                    "--spool", "/tmp/x", "--share", "notes", "--share-root", "/tmp/y",
                    "--node", "n", "--identity", "/tmp/i", "--owner-key", "/tmp/k",
                    "--salt", "zzzz",
                ]
            )
        self.assertEqual(ctx.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
