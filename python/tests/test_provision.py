"""``rrcp-provision`` smoketests (§2 companion tooling).

Provisioning is offline key-material generation; no Reticulum transport
is booted. Both subcommands are idempotent: an existing file is loaded
and re-printed, never regenerated.
"""

import os
import tempfile
import unittest
from unittest import mock

from rrcp import load_owner
from rrcp.provision import main as provision_main


class ProvisionIdentityTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = os.path.join(self._tmp.name, "node-a.identity")

    def provision(self, *argv):
        stdout = []
        with mock.patch("sys.stdout", new=MockSink(stdout)), mock.patch(
            "sys.stderr", new=MockSink([])
        ):
            self.assertEqual(provision_main(list(argv)), 0)
        return "\n".join(stdout)

    def test_identity_creates_file_and_prints_hashes(self):
        output = self.provision("identity", self.path)
        self.assertTrue(os.path.exists(self.path))
        self.assertIn("identity: ", output)
        # the destination hash line is the --peer value for remote nodes
        self.assertIn("destination: ", output)
        identity, owner_hash = load_owner(self.path)
        self.assertIn(f"identity: {identity.hash.hex()}", output)
        # the transport destination hash derives from the identity
        import RNS

        destination = RNS.Destination.hash_from_name_and_identity(
            "rrcp.transport", identity
        )
        self.assertIn(f"destination: {destination.hex()}", output)

    def test_identity_is_idempotent(self):
        first = self.provision("identity", self.path)
        mtime = os.path.getmtime(self.path)
        second = self.provision("identity", self.path)
        self.assertEqual(first, second)
        self.assertEqual(os.path.getmtime(self.path), mtime)


class ProvisionOwnerTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.path = os.path.join(self._tmp.name, "owner.identity")

    def provision(self, *argv):
        stdout = []
        with mock.patch("sys.stdout", new=MockSink(stdout)), mock.patch(
            "sys.stderr", new=MockSink([])
        ):
            self.assertEqual(provision_main(list(argv)), 0)
        return "\n".join(stdout)

    def test_owner_creates_identity_and_prints_trust_anchor(self):
        output = self.provision("owner", self.path)
        self.assertTrue(os.path.exists(self.path))
        identity, owner_hash = load_owner(self.path)
        self.assertIn(f"owner: {owner_hash.hex()}", output)

    def test_owner_is_idempotent(self):
        first = self.provision("owner", self.path)
        second = self.provision("owner", self.path)
        self.assertEqual(first, second)

    def test_owner_rejects_non_identity_file(self):
        junk = os.path.join(self._tmp.name, "junk.identity")
        with open(junk, "wb") as handle:
            handle.write(b"not an identity")
        with self.assertRaises(SystemExit):
            self.provision("owner", junk)


class MockSink:
    """Minimal file-like sink capturing written lines."""

    def __init__(self, sink):
        self._sink = sink

    def write(self, text):
        self._sink.append(text)

    def flush(self):
        pass


if __name__ == "__main__":
    unittest.main()
