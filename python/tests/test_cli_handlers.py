"""Daemon handler-wiring convergence test (no transport).

Two nodes, two spools, both dispatchers wired with the same
`build_handlers` factory rrcpd uses. The "transport" is simulated by
copying tx/ envelope bytes into the peer's rx/ — proving that the
§6.2 verb loop (manifest -> pull -> delta) closes bidirectionally over
a single link until both sides converge, all under Dacar enforcement.
"""

import os
import tempfile
import unittest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from rrcp import Dispatcher, SharePolicy, Spool
from rrcp.auth import ShareAuthority
from rrcp.cli import build_handlers
from rrcp.sync.engine import SyncEngine
from rrcp.sync.index import SyncIndex

SALT = bytes(range(32))
T0 = 1795679000


def _identity(seed):
    return bytes(range(seed, seed + 16))


def _owner():
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

    key = Ed25519PrivateKey.from_private_bytes(bytes(range(200, 232)))
    pem = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    digest = hashes.Hash(hashes.SHA256())
    digest.update(key.public_key().public_bytes_raw())
    return key, pem, digest.finalize()[:16]


def make_node(name, owner_key, owner_pem, owner_hash, identity_hash, peer_hash, seed_dir):
    """One wired node: spool + engine + dispatcher with reply enqueueing."""
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    spool = Spool(os.path.join(seed_dir, f"spool-{name}"))
    share_root = os.path.join(seed_dir, f"share-{name}")
    os.makedirs(share_root, exist_ok=True)
    index = SyncIndex(share="notes", root=share_root, node=name)
    engine = SyncEngine(index, share_root)
    # the owner key here represents the grants issued to THIS node
    node_key = load_pem_private_key(owner_pem, password=None)
    authority = ShareAuthority("notes", node_key, owner_hash, salt=SALT)
    policy = SharePolicy(
        owner_hash, salt=SALT, owner_public_key=node_key.public_key().public_bytes_raw()
    )
    handlers = build_handlers(engine, spool, authority, identity_hash, peer_hash, now=T0 + 60)
    dispatcher = Dispatcher(spool, policy, handlers, now=T0 + 60)
    return spool, engine, dispatcher


class HandlerConvergenceTests(unittest.TestCase):
    def test_bidirectional_loop_converges(self):
        owner_key, owner_pem, owner_hash = _owner()
        alice_hash = _identity(1)
        bob_hash = _identity(4)
        base = tempfile.mkdtemp(prefix="rrcp-loop-")
        self.addCleanup(
            lambda: __import__("shutil").rmtree(base, ignore_errors=True)
        )

        # both nodes get grants from the same owner (the real deployment
        # provisions receivers out-of-band; caps travel on the jobs)
        alice_grants = ShareAuthority("notes", owner_key, owner_hash, salt=SALT)

        spool_a, engine_a, dispatcher_a = make_node(
            "alice", owner_key, owner_pem, owner_hash, alice_hash, bob_hash, base
        )
        spool_b, engine_b, dispatcher_b = make_node(
            "bob", owner_key, owner_pem, owner_hash, bob_hash, alice_hash, base
        )

        # alice edits a file
        doc = os.path.join(engine_a.root, "doc.md")
        with open(doc, "wb") as handle:
            handle.write(b"# shared notes\n")
        os.utime(doc, (T0, T0))
        engine_a.scan()
        self.assertEqual(engine_a.index.entries["doc.md"].ver, {"alice": 1})

        # alice announces: manifest job toward bob (as rrcpd does on scan)
        from rrcp import Envelope
        from rrcp.auth import RELATION_WRITE
        from rrcp.cli import DEFAULT_TTL
        import uuid

        manifest = Envelope(
            {
                "v": "1",
                "id": uuid.uuid4().hex[:8],
                "grade": "A",
                "src": alice_hash.hex(),
                "dst": bob_hash.hex(),
                "created": str(T0 + 60),
                "ttl": str(DEFAULT_TTL),
                "cmd": "sync-manifest",
                "args": "share=notes",
                "cap": alice_grants.mint(RELATION_WRITE, alice_hash),
            },
            engine_a.manifest_payload(),
        )
        spool_a.enqueue(manifest)

        # simulated link: exchange jobs between the two spools until quiet
        def exchange(spool_from, spool_to, direction):
            moved = 0
            for envelope, path in spool_from.jobs("tx"):
                with open(path, "rb") as handle:
                    spool_to.receive(handle.read())
                os.remove(path)
                moved += 1
            return moved

        for _ in range(20):
            dispatcher_a.process_rx(sender_hash=bob_hash)
            dispatcher_b.process_rx(sender_hash=alice_hash)
            moved = exchange(spool_a, spool_b, "a2b")
            moved += exchange(spool_b, spool_a, "b2a")
            if not moved:
                break

        # bob converged on alice's edit
        received = os.path.join(engine_b.root, "doc.md")
        self.assertTrue(os.path.exists(received))
        with open(received, "rb") as handle:
            self.assertEqual(handle.read(), b"# shared notes\n")
        self.assertEqual(
            engine_b.index.entries["doc.md"].ver, engine_a.index.entries["doc.md"].ver
        )
        # loop reached quiescence: no jobs left anywhere
        self.assertEqual(spool_a.jobs("tx"), [])
        self.assertEqual(spool_b.jobs("tx"), [])
        self.assertEqual(spool_a.jobs("rx"), [])
        self.assertEqual(spool_b.jobs("rx"), [])


if __name__ == "__main__":
    unittest.main()
