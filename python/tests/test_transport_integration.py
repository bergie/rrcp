"""Python-to-python transport integration over RNS TCP loopback.

The canonical §4.1 flow end to end: node A scans a real share directory,
enqueues a small sync-manifest job (grade A, link.request path) and a bulk
sync-delta job (grade G, RNS Resource path) carrying Dacar caps minted for
A's link-attested identity, connects to node B's announced destination, and
drains the spool. Node B runs as a subprocess (RNS transport state is
process-global), ingests both jobs, dispatches them through its Dacar
policy, and applies the delta to its share.
"""

import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest

import RNS
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from rrcp import (
    Dispatcher,
    Envelope,
    RELATION_WRITE,
    ShareAuthority,
    SharePolicy,
    Spool,
)
from rrcp.sync.engine import SyncEngine
from rrcp.sync.index import SyncIndex
from rrcp.transport import Transport

SALT = bytes(range(32))
T0 = 1795679000
PYTHON_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NODE_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_rrcp_node.py")


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def rns_config(port, *, server):
    directory = tempfile.mkdtemp(prefix="rrcp-rns-")
    if server:
        interface = (
            "  [[Loop Server]]\n"
            "    type = TCPServerInterface\n"
            "    interface_enabled = True\n"
            f"    listen_ip = 127.0.0.1\n"
            f"    listen_port = {port}\n"
        )
    else:
        interface = (
            "  [[Loop Client]]\n"
            "    type = TCPClientInterface\n"
            "    interface_enabled = True\n"
            f"    target_host = 127.0.0.1\n"
            f"    target_port = {port}\n"
        )
    with open(os.path.join(directory, "config"), "w") as handle:
        handle.write(
            "[reticulum]\nenable_transport = False\nshare_instance = No\n\n[interfaces]\n\n"
            + interface
        )
    return directory


def _sha256_pub(public_key):
    digest = hashes.Hash(hashes.SHA256())
    digest.update(public_key.public_bytes_raw())
    return digest.finalize()[:16]


def _await(condition, timeout=30, interval=0.2):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if condition():
            return True
        time.sleep(interval)
    return False


class TransportIntegrationTests(unittest.TestCase):
    def test_python_to_python_folder_sync(self):
        port = free_port()
        cfg_a = rns_config(port, server=False)
        cfg_b = rns_config(port, server=True)

        base = tempfile.mkdtemp(prefix="rrcp-e2e-")
        spool_a = Spool(os.path.join(base, "spool-a"))
        share_a = os.path.join(base, "share-a")
        spool_b_root = os.path.join(base, "spool-b")
        share_b = os.path.join(base, "share-b")
        ready_file = os.path.join(base, "nodeb.ready")
        log_file = os.path.join(base, "nodeb.log")
        err_file = os.path.join(base, "nodeb-err.log")
        events_file = os.path.join(base, "nodeb-events.log")

        # shared provisioning: one share owner, one namespace salt
        owner_key = Ed25519PrivateKey.generate()
        owner_hash = _sha256_pub(owner_key.public_key())
        owner_pem = os.path.join(base, "owner.pem")
        with open(owner_pem, "wb") as handle:
            handle.write(
                owner_key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
            )

        # node identities, generated before either Reticulum starts
        identity_a = RNS.Identity()
        identity_b = RNS.Identity()
        identity_a.to_file(os.path.join(base, "identity-a"))
        identity_b.to_file(os.path.join(base, "identity-b"))

        env = dict(os.environ)
        env["PYTHONPATH"] = PYTHON_DIR + os.pathsep + env.get("PYTHONPATH", "")
        child = subprocess.Popen(
            [
                sys.executable,
                NODE_SCRIPT,
                cfg_b,
                spool_b_root,
                share_b,
                os.path.join(base, "identity-b"),
                owner_pem,
                SALT.hex(),
                ready_file,
                log_file,
                events_file,
            ],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=open(err_file, "wb"),
        )
        try:
            self.assertTrue(
                _await(lambda: os.path.exists(ready_file), timeout=45),
                "peer node never signalled readiness",
            )
            # ready file: `<transport destination hash> <identity hash>`
            peer_hash = bytes.fromhex(open(ready_file).read().split()[0])

            # -- node A provisioning --------------------------------------
            RNS.Reticulum(cfg_a)
            spool = spool_a
            policy = SharePolicy(
                owner_hash, salt=SALT, owner_public_key=owner_key.public_key().public_bytes_raw()
            )
            index = SyncIndex(share="notes", root=share_a, node="nodea")
            engine = SyncEngine(index, share_a)
            manifests_seen = []
            dispatcher = Dispatcher(
                spool,
                policy,
                {"sync-manifest": lambda env_, args: manifests_seen.append(env_)},
                now=T0 + 60,
            )
            transport = Transport(identity_a, spool, dispatcher, stamps=False)

            # -- local edit, scan, enqueue both wire paths -----------------
            note = os.path.join(share_a, "gear", "anchor-watch.md")
            os.makedirs(os.path.dirname(note), exist_ok=True)
            content = b"# Anchor watch\n\n" + b"prose lines make this delta bulk-sized. " * 40
            with open(note, "wb") as handle:
                handle.write(content)
            os.utime(note, (T0, T0))
            engine.scan()
            self.assertEqual(index.entries["gear/anchor-watch.md"].ver, {"nodea": 1})

            authority = ShareAuthority("notes", owner_key, owner_hash, salt=SALT)
            cap = authority.mint(RELATION_WRITE, identity_a.hash)
            src = identity_a.hash.hex()
            common = {
                "v": "1",
                "grade": "A",
                "src": src,
                "dst": peer_hash.hex(),
                "created": str(T0 + 60),
                "ttl": "3628800",
                "cap": cap,
            }
            manifest = Envelope(
                {**common, "id": "00000001", "cmd": "sync-manifest", "args": "share=notes"},
                engine.manifest_payload(),
            )
            delta = Envelope(
                {**common, "id": "00000002", "cmd": "sync-delta", "args": "share=notes"},
                engine.build_pull_delta(["gear/anchor-watch.md"]),
            )
            spool.enqueue(manifest)
            spool.enqueue(delta)
            self.assertEqual(len(spool.jobs("tx")), 2)

            # -- discover, connect, drain ----------------------------------
            self.assertTrue(
                _await(lambda: RNS.Transport.has_path(peer_hash), timeout=45),
                "no path to peer learned from announce",
            )
            transport.connect(peer_hash)
            self.assertTrue(
                _await(lambda: not spool.jobs("tx"), timeout=45),
                "spool never drained",
            )
            self.assertEqual(transport.events[-1][:2], ("sent", "00000002"))

            # -- verify peer applied the sync ------------------------------
            received = os.path.join(share_b, "gear", "anchor-watch.md")
            self.assertTrue(
                _await(lambda: os.path.exists(received), timeout=45),
                "peer share never received the synced file",
            )
            with open(received, "rb") as handle:
                self.assertEqual(handle.read(), content)
            self.assertTrue(
                _await(
                    lambda: os.path.exists(log_file)
                    and "manifest" in open(log_file).read()
                    and "delta" in open(log_file).read(),
                    timeout=15,
                ),
                "peer dispatcher log missing both verb records",
            )
            with open(log_file) as handle:
                log_text = handle.read()
            self.assertIn("delta written=['gear/anchor-watch.md']", log_text)
            self.assertIn("manifest", log_text)
            # both jobs were committed: seen markers and xferlog recorded
            self.assertEqual(len(os.listdir(os.path.join(spool_b_root, "seen"))), 2)
            with open(os.path.join(spool_b_root, "state", "xferlog")) as handle:
                lines = handle.read().strip().split("\n")
            self.assertEqual(len(lines), 2)
            self.assertTrue(all(line.endswith("delivered") for line in lines))
        finally:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()


if __name__ == "__main__":
    unittest.main()
