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

def valid_args(**overrides):
    args = [
        "--spool", "/tmp/x", "--share", "notes", "--share-root", "/tmp/y",
        "--node", "n", "--identity", "/tmp/i", "--owner-key", "/tmp/k",
        "--salt", "00",
    ]
    return args + overrides.pop("extra", [])


class ShareSourceValidationTests(unittest.TestCase):
    """--config and --share/--share-root are mutually exclusive."""

    def _main(self, argv):
        from rrcp.cli import main

        with self.assertRaises(SystemExit) as ctx:
            main(argv)
        return ctx.exception.code

    def test_both_share_sources_rejected(self):
        code = self._main(
            valid_args(extra=["--config", "/tmp/rrcpd.conf"])
        )
        self.assertEqual(code, 2)

    def test_share_without_root_rejected(self):
        code = self._main(
            ["--spool", "/tmp/x", "--share", "notes", "--node", "n",
             "--identity", "/tmp/i", "--owner-key", "/tmp/k", "--salt", "00"]
        )
        self.assertEqual(code, 2)

    def test_max_file_bytes_with_config_rejected(self):
        code = self._main(
            valid_args(extra=["--config", "/tmp/rrcpd.conf", "--max-file-bytes", "1024"])
        )
        self.assertEqual(code, 2)
