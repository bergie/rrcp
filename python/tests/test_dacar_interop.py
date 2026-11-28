"""Cross-tool interop: grants minted by the ``dacar`` CLI authorize in RRCP.

The issuer-hash and payload conventions are shared (RNS identity hashes,
dacar operation payloads), so the dacar CLI's ``grant --no-apply`` output —
the hex operation payload it prints on stdout — can be used directly as an
RRCP ``--cap`` provision or envelope ``cap`` token. This test runs the real
dacar CLI; skipped when it is not installed.
"""

import os
import shutil
import subprocess
import tempfile
import unittest

import RNS

from rrcp import SharePolicy, load_owner

SALT = bytes(range(32))


@unittest.skipIf(shutil.which("dacar") is None, "the dacar CLI is not installed")
class DacarCliInteropTests(unittest.TestCase):
    def test_cli_minted_grants_authorize_in_rrcp(self):
        base = tempfile.mkdtemp(prefix="rrcp-dacar-")
        self.addCleanup(lambda: shutil.rmtree(base, ignore_errors=True))

        owner_identity = RNS.Identity()
        owner_path = os.path.join(base, "owner.identity")
        owner_identity.to_file(owner_path)

        grantee = RNS.Identity(create_keys=False)
        grantee.load_private_key(bytes(range(64)))

        def dacar(*argv):
            """Run the dacar CLI; stdout carries hex payloads, stderr summaries."""
            return subprocess.run(
                ["dacar", *argv],
                cwd=base,
                capture_output=True,
                text=True,
                check=True,
            )

        dacar("init", "--store", "store", "--identity", "owner.identity", "--salt", SALT.hex())
        write_token = dacar(
            "grant", "--store", "store", grantee.hash.hex(), "write", "rrcp:sync:notes", "--no-apply"
        ).stdout.strip()
        read_token = dacar(
            "grant", "--store", "store", grantee.hash.hex(), "read", "rrcp:sync:notes", "--no-apply"
        ).stdout.strip()

        policy = SharePolicy(
            owner_identity.hash,
            salt=SALT,
            owner_public_key=owner_identity.sig_pub_bytes,
        )
        # the hex tokens authorize exactly like rrcp-minted base64url caps
        policy.authorize("sync-delta", write_token, grantee.hash, "notes")
        policy.authorize("sync-pull", read_token, grantee.hash, "notes")


if __name__ == "__main__":
    unittest.main()
