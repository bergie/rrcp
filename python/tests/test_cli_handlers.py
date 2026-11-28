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
import uuid


from rrcp import Dispatcher, Envelope, SharePolicy, Spool
from rrcp.auth import RELATION_READ, RELATION_WRITE, ProvisionedCaps, ShareAuthority
from rrcp.cli import DEFAULT_TTL, ShareMount, build_handlers
from rrcp.sync.engine import SyncEngine
from rrcp.sync.index import FileEntry, SyncIndex

SALT = bytes(range(32))
T0 = 1795679000


def _identity(seed):
    return bytes(range(seed, seed + 16))


def _owner():
    from tests.support import make_owner

    return make_owner()


def make_node(name, owner_identity, owner_hash, identity_hash, seed_dir, authority=None):
    """One wired node: spool + engine + dispatcher with reply enqueueing.

    *authority* defaults to a minting ShareAuthority over *owner_identity*;
    pass a ProvisionedCaps to exercise the non-owner (grants-only) mode.
    """
    from rrcp import ProvisionedCaps

    spool = Spool(os.path.join(seed_dir, f"spool-{name}"))
    share_root = os.path.join(seed_dir, f"share-{name}")
    os.makedirs(share_root, exist_ok=True)
    index = SyncIndex(share="notes", root=share_root, node=name)
    engine = SyncEngine(index, share_root)
    # the owner identity here represents the grants issued to THIS node
    if authority is None:
        authority = ShareAuthority("notes", owner_identity, salt=SALT)
    policy = SharePolicy(
        owner_hash, salt=SALT, owner_public_key=owner_identity.sig_pub_bytes
    )
    handlers = build_handlers(
        {engine.index.share: ShareMount(engine, authority)}, spool, identity_hash, now=T0 + 60
    )
    dispatcher = Dispatcher(spool, policy, handlers, now=T0 + 60)
    return spool, engine, dispatcher


class HandlerConvergenceTests(unittest.TestCase):
    def test_bidirectional_loop_converges(self):
        owner_identity, owner_hash = _owner()
        alice_hash = _identity(1)
        bob_hash = _identity(4)
        base = tempfile.mkdtemp(prefix="rrcp-loop-")
        self.addCleanup(
            lambda: __import__("shutil").rmtree(base, ignore_errors=True)
        )

        # both nodes get grants from the same owner (the real deployment
        # provisions receivers out-of-band; caps travel on the jobs)
        alice_grants = ShareAuthority("notes", owner_identity, salt=SALT)

        spool_a, engine_a, dispatcher_a = make_node(
            "alice", owner_identity, owner_hash, alice_hash, base
        )
        spool_b, engine_b, dispatcher_b = make_node(
            "bob", owner_identity, owner_hash, bob_hash, base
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
        # loop reached quiescence: no jobs left anywhere, and every reply
        # job was addressed to the job that triggered it
        self.assertEqual(spool_a.jobs("tx"), [])
        self.assertEqual(spool_b.jobs("tx"), [])
        self.assertEqual(spool_a.jobs("rx"), [])
        self.assertEqual(spool_b.jobs("rx"), [])

    def test_replies_address_the_triggering_job_sender(self):
        owner_identity, owner_hash = _owner()
        alice_hash = _identity(1)
        bob_hash = _identity(4)
        base = tempfile.mkdtemp(prefix="rrcp-dst-")
        self.addCleanup(
            lambda: __import__("shutil").rmtree(base, ignore_errors=True)
        )
        spool_b, engine_b, _ = make_node(
            "bob", owner_identity, owner_hash, bob_hash, base
        )
        # a manifest from alice (bob constructed with no peer knowledge)
        authority = ShareAuthority("notes", owner_identity, salt=SALT)
        from rrcp import Envelope
        from rrcp.auth import RELATION_WRITE

        manifest = Envelope(
            {
                "v": "1",
                "id": "0000000c",
                "grade": "A",
                "src": alice_hash.hex(),
                "dst": bob_hash.hex(),
                "created": str(T0 + 60),
                "ttl": "604800",
                "cmd": "sync-manifest",
                "args": "share=notes",
                "cap": authority.mint(RELATION_WRITE, alice_hash),
            },
            engine_b.manifest_payload(),
        )
        handlers = build_handlers(
            {"notes": ShareMount(engine_b, authority)}, spool_b, bob_hash, now=T0 + 60
        )
        handlers["sync-manifest"](manifest, {"share": "notes"})
        # bob has nothing new, but the ghost path alice announced would be
        # unknown to bob only if announced; alice's manifest here is bob's
        # own empty index, so no reply is queued — drive a pull instead
        index_a_entry = FileEntry(
            path="from-alice.md", sha256="3" * 64, mtime=T0, size=3, ver={"alice": 2}
        )
        manifest_alice = Envelope(
            {
                "v": "1",
                "id": "0000000d",
                "grade": "A",
                "src": alice_hash.hex(),
                "dst": bob_hash.hex(),
                "created": str(T0 + 60),
                "ttl": "604800",
                "cmd": "sync-manifest",
                "args": "share=notes",
                "cap": authority.mint(RELATION_WRITE, alice_hash),
            },
            (index_a_entry.to_line() + "\n").encode(),
        )
        handlers["sync-manifest"](manifest_alice, {"share": "notes"})
        jobs = spool_b.jobs("tx")
        # two handler calls: each yields a reply-manifest, plus the
        # sync-pull for alice's remote-new path
        self.assertEqual(len(jobs), 3)
        pull = next(envelope for envelope, _ in jobs if envelope.cmd == "sync-pull")
        # the reply is addressed to alice — the manifest's src — even
        # though build_handlers was never told about alice
        self.assertEqual(pull.fields["dst"], alice_hash.hex())

    def test_manifest_exchange_terminates_via_no_ack(self):
        owner_identity, owner_hash = _owner()
        alice_hash = _identity(1)
        bob_hash = _identity(4)
        base = tempfile.mkdtemp(prefix="rrcp-noack-")
        self.addCleanup(
            lambda: __import__("shutil").rmtree(base, ignore_errors=True)
        )
        spool_b, engine_b, _ = make_node(
            "bob", owner_identity, owner_hash, bob_hash, base
        )
        authority = ShareAuthority("notes", owner_identity, salt=SALT)
        from rrcp import Envelope
        from rrcp.auth import RELATION_WRITE

        handlers = build_handlers(
            {"notes": ShareMount(engine_b, authority)}, spool_b, bob_hash, now=T0 + 60
        )
        manifest = Envelope(
            {
                "v": "1",
                "id": "0000000e",
                "grade": "A",
                "src": alice_hash.hex(),
                "dst": bob_hash.hex(),
                "created": str(T0 + 60),
                "ttl": "604800",
                "cmd": "sync-manifest",
                "args": "share=notes",
                "cap": authority.mint(RELATION_WRITE, alice_hash),
            },
            engine_b.manifest_payload(),
        )
        handlers["sync-manifest"](manifest, {"share": "notes"})
        replies = spool_b.jobs("tx")
        self.assertEqual(len(replies), 1)
        ack = replies[0][0]
        self.assertEqual(ack.cmd, "sync-manifest")
        self.assertEqual(ack.fields["dst"], alice_hash.hex())
        self.assertIn("no_ack=1", ack.fields["args"])
        # a no_ack manifest never triggers a counter-reply: the exchange
        # terminates after one round (same queued filenames before/after)
        before = [os.path.basename(path) for _, path in spool_b.jobs("tx")]
        handlers["sync-manifest"](ack, {"share": "notes", "no_ack": "1"})
        after = [os.path.basename(path) for _, path in spool_b.jobs("tx")]
        self.assertEqual(after, before)

    def test_non_owner_node_converges_with_provisioned_caps(self):
        # the finer-grained flow: bob holds no owner key, only grant
        # tokens minted by the owner (as `dacar grant --no-apply`
        # produces). His replies and proactive jobs carry the canned
        # caps, receivers authorize them against the pinned owner key,
        # and the full bidirectional verb loop still converges.
        owner_identity, owner_hash = _owner()
        alice_hash = _identity(1)
        bob_hash = _identity(4)
        base = tempfile.mkdtemp(prefix="rrcp-prov-")
        self.addCleanup(
            lambda: __import__("shutil").rmtree(base, ignore_errors=True)
        )
        owner_authority = ShareAuthority("notes", owner_identity, salt=SALT)
        bob_caps = ProvisionedCaps(
            owner_hash,
            SALT,
            owner_identity.sig_pub_bytes,
            bob_hash,
            share="notes",
            caps={
                "write": owner_authority.mint(RELATION_WRITE, bob_hash),
                "read": owner_authority.mint(RELATION_READ, bob_hash),
            },
        )
        spool_a, engine_a, dispatcher_a = make_node(
            "alice", owner_identity, owner_hash, alice_hash, base
        )
        spool_b, engine_b, dispatcher_b = make_node(
            "bob", owner_identity, owner_hash, bob_hash, base, authority=bob_caps
        )

        # bob edits a file and answers alice's manifest with the canned caps
        doc = os.path.join(engine_b.root, "from-bob.md")
        with open(doc, "wb") as handle:
            handle.write(b"# provisioned node\n")
        os.utime(doc, (T0, T0))
        engine_b.scan()

        alice_grants = ShareAuthority("notes", owner_identity, salt=SALT)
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

        def exchange(spool_from, spool_to):
            moved = 0
            for envelope, path in spool_from.jobs("tx"):
                with open(path, "rb") as handle:
                    spool_to.receive(handle.read())
                os.remove(path)
                moved += 1
            return moved

        # first round: bob answers alice's manifest — inspect his reply
        # jobs while they are still queued, before driving to quiescence
        exchange(spool_a, spool_b)
        dispatcher_b.process_rx(sender_hash=alice_hash)
        from rrcp.auth import decode_cap

        replies = spool_b.jobs("tx")
        self.assertTrue(replies)
        for envelope, _ in replies:
            operation = decode_cap(envelope.fields["cap"])
            # every bob-authored job carried a canned token: issued by
            # the owner for bob, not a fresh owner-key mint
            self.assertEqual(operation.tuple.issuer, owner_hash)
            self.assertEqual(operation.tuple.grantee, bob_hash)

        for _ in range(20):
            dispatcher_a.process_rx(sender_hash=bob_hash)
            dispatcher_b.process_rx(sender_hash=alice_hash)
            moved = exchange(spool_a, spool_b)
            moved += exchange(spool_b, spool_a)
            if not moved:
                break

        # bob's edit converged on alice under provisioned-cap authorization
        self.assertTrue(os.path.exists(os.path.join(engine_a.root, "from-bob.md")))
        self.assertEqual(spool_a.jobs("tx"), [])
        self.assertEqual(spool_b.jobs("tx"), [])

    def test_share_mismatched_job_never_touches_the_mounted_share(self):
        # a peer with a legitimate write grant on share "books" must not
        # be able to push into the "notes" share a node happens to mount:
        # the dispatcher authorizes the claimed object (rrcp:sync:books,
        # which evaluates ALLOW), so the handlers themselves must refuse
        # to run against a different share's local state
        owner_identity, owner_hash = _owner()
        alice_hash = _identity(1)
        bob_hash = _identity(4)
        base = tempfile.mkdtemp(prefix="rrcp-share-")
        self.addCleanup(
            lambda: __import__("shutil").rmtree(base, ignore_errors=True)
        )
        spool_b, engine_b, dispatcher_b = make_node(
            "bob", owner_identity, owner_hash, bob_hash, base
        )
        books_authority = ShareAuthority("books", owner_identity, salt=SALT)
        envelope = Envelope(
            {
                "v": "1",
                "id": uuid.uuid4().hex[:8],
                "grade": "G",
                "src": alice_hash.hex(),
                "dst": bob_hash.hex(),
                "created": str(T0 + 60),
                "ttl": str(DEFAULT_TTL),
                "cmd": "sync-delta",
                "args": "share=books",
                "cap": books_authority.mint(RELATION_WRITE, alice_hash),
            },
            b"not really a delta",
        )
        spool_b.receive(envelope.serialize())
        receipts = dispatcher_b.process_rx(sender_hash=alice_hash)
        self.assertEqual(receipts[0].status, "rejected")
        self.assertEqual(receipts[0].reason, "handler-error")
        # nothing was applied to the mounted share
        self.assertEqual(engine_b.index.entries, {})
        self.assertEqual(os.listdir(engine_b.root), [])


if __name__ == "__main__":
    unittest.main()
