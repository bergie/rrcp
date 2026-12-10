"""Multi-share daemon wiring (§6 named shares in one process).

Covers the `[share:NAME]` config parsing, the per-share mount wiring,
and a two-share no-transport convergence loop: one node mounting
`notes` + `books` exchanges manifests, pulls, and deltas with a peer
mounting the same two shares, under per-share Dacar authorization.
"""

import os
import tempfile
import unittest
import uuid
from types import SimpleNamespace

from rrcp import Dispatcher, Envelope, SharePolicy, Spool
from rrcp.auth import RELATION_READ, RELATION_WRITE, ShareAuthority
from rrcp.cli import DEFAULT_TTL, ShareMount, build_handlers, build_mounts, parse_share_config
from rrcp.cli import manifest_envelope
from rrcp.sync.engine import SyncEngine
from rrcp.sync.index import SyncIndex
from tests.support import make_owner

SALT = bytes(range(32))
T0 = 1795679000
NOW = T0 + 60

PEER = "096f0e32eff4d7d050690ce5a29eec70"

CONFIG = """\
[share:notes]
root = {base}/notes
peer = {peer}

[share:books]
root = {base}/books
max_file_bytes = 128
ignore = *.draft
"""


def _identity(seed):
    return bytes(range(seed, seed + 16))


def write_config(base, extra=""):
    path = os.path.join(base, "rrcpd.conf")
    with open(path, "w") as handle:
        handle.write(CONFIG.format(base=base, peer=PEER) + extra)
    return path


def owner_args(owner_identity_path, **overrides):
    args = SimpleNamespace(
        config=None,
        share=None,
        share_root=None,
        node="tdeck",
        max_file_bytes=None,
        peer=None,
        salt=SALT.hex(),
        owner_key=owner_identity_path,
        owner_public_key=None,
        cap=[],
    )
    for key, value in overrides.items():
        setattr(args, key, value)
    return args


def write_owner(base):
    identity, _ = make_owner()
    path = os.path.join(base, "owner.identity")
    identity.to_file(path)
    return identity, path


class ParseShareConfigTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = self._tmp.name

    def test_parse_two_shares_with_per_share_options(self):
        path = write_config(self.base)
        shares, global_caps = parse_share_config(path)
        self.assertEqual(list(shares), ["notes", "books"])
        self.assertEqual(shares["notes"]["root"], f"{self.base}/notes")
        self.assertEqual(shares["notes"]["peer"], PEER)
        self.assertEqual(shares["books"]["max_file_bytes"], "128")
        self.assertEqual(shares["books"]["ignore"], "*.draft")

    def test_missing_root_rejected(self):
        path = os.path.join(self.base, "bad.conf")
        with open(path, "w") as handle:
            handle.write("[share:notes]\npeer = 00\n")
        with self.assertRaises(ValueError):
            parse_share_config(path)

    def test_unexpected_section_rejected(self):
        path = os.path.join(self.base, "bad.conf")
        with open(path, "w") as handle:
            handle.write("[share:notes]\nroot = /notes\n\n[daemon]\ninterval = 30\n")
        with self.assertRaises(ValueError):
            parse_share_config(path)

    def test_malformed_share_name_rejected(self):
        path = os.path.join(self.base, "bad.conf")
        with open(path, "w") as handle:
            handle.write("[share:my notes]\nroot = /notes\n")
        with self.assertRaises(ValueError):
            parse_share_config(path)

    def test_duplicate_share_rejected(self):
        path = os.path.join(self.base, "bad.conf")
        with open(path, "w") as handle:
            handle.write("[share:notes]\nroot = /a\n\n[share:notes]\nroot = /b\n")
        with self.assertRaises(ValueError):
            parse_share_config(path)

    def test_bad_peer_hash_rejected(self):
        path = os.path.join(self.base, "bad.conf")
        with open(path, "w") as handle:
            handle.write("[share:notes]\nroot = /a\npeer = zz\n")
        with self.assertRaises(ValueError):
            parse_share_config(path)

    def test_empty_config_rejected(self):
        path = os.path.join(self.base, "empty.conf")
        with open(path, "w") as handle:
            handle.write("")
        with self.assertRaises(ValueError):
            parse_share_config(path)

    def test_caps_section_parses_and_applies(self):
        path = os.path.join(self.base, "caps.conf")
        with open(path, "w") as handle:
            handle.write(
                "[caps]\nread = READA\nwrite = WRITEA\n\n"
                "[share:notes]\nroot = /notes\n\n"
                "[share:archive]\nroot = /archive\ncaps = read=READB\n"
            )
        shares, global_caps = parse_share_config(path)
        self.assertEqual(global_caps, {"read": "READA", "write": "WRITEA"})
        # per-share caps override only the relations they name
        self.assertEqual(shares["notes"]["caps"], {})
        self.assertEqual(shares["archive"]["caps"], {"read": "READB"})

    def test_empty_caps_section_value_rejected(self):
        path = os.path.join(self.base, "bad.conf")
        with open(path, "w") as handle:
            handle.write("[caps]\nread = \n\n[share:notes]\nroot = /a\n")
        with self.assertRaises(ValueError):
            parse_share_config(path)

    def test_malformed_per_share_caps_rejected(self):
        path = os.path.join(self.base, "bad.conf")
        with open(path, "w") as handle:
            handle.write("[share:notes]\nroot = /a\ncaps = readNOTOKEN\n")
        with self.assertRaises(ValueError):
            parse_share_config(path)

    def test_repeated_per_share_relation_rejected(self):
        path = os.path.join(self.base, "bad.conf")
        with open(path, "w") as handle:
            handle.write("[share:notes]\nroot = /a\ncaps = read=A read=B\n")
        with self.assertRaises(ValueError):
            parse_share_config(path)

    def test_unknown_global_caps_relation_rejected(self):
        # a typo'd relation must fail the parse, not silently grant nothing
        path = os.path.join(self.base, "bad.conf")
        with open(path, "w") as handle:
            handle.write("[caps]\nreaad = TOKEN\n\n[share:notes]\nroot = /a\n")
        with self.assertRaises(ValueError):
            parse_share_config(path)

    def test_unknown_per_share_caps_relation_rejected(self):
        path = os.path.join(self.base, "bad.conf")
        with open(path, "w") as handle:
            handle.write("[share:notes]\nroot = /a\ncaps = reaad=TOKEN\n")
        with self.assertRaises(ValueError):
            parse_share_config(path)


class BuildMountsTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = self._tmp.name
        self.owner_identity, self.owner_path = write_owner(self.base)

    def test_mounts_from_config(self):
        path = write_config(self.base)
        args = owner_args(self.owner_path, config=path, peer="f" * 32)
        spool = Spool(os.path.join(self.base, "spool"))
        mounts, owner_hash, owner_public_key = build_mounts(args, spool, _identity(1))
        self.assertEqual(list(mounts), ["notes", "books"])
        # per-share peer overrides the global default
        self.assertEqual(mounts["notes"].peer.hex(), PEER)
        self.assertEqual(mounts["books"].peer.hex(), "f" * 32)
        # per-share engine policy applied
        self.assertEqual(mounts["books"].engine.index.max_file_bytes, 128)
        self.assertEqual(mounts["books"].engine.index.ignore, ("*.draft",))
        # per-share authorities mint on the right Dacar object
        from rrcp.auth import share_object

        self.assertEqual(mounts["notes"].authority.object_id, share_object("notes"))
        self.assertEqual(mounts["books"].authority.object_id, share_object("books"))
        # the global default peer applies to unlabeled shares
        args2 = owner_args(self.owner_path, config=path)
        mounts2, _, _ = build_mounts(args2, spool, _identity(1))
        self.assertIsNone(mounts2["books"].peer)
        self.assertEqual(mounts2["notes"].peer.hex(), PEER)

    def test_mounts_from_one_share_shorthand(self):
        args = owner_args(
            self.owner_path, share="notes", share_root=os.path.join(self.base, "notes")
        )
        spool = Spool(os.path.join(self.base, "spool"))
        mounts, _, _ = build_mounts(args, spool, _identity(1))
        self.assertEqual(list(mounts), ["notes"])
        self.assertEqual(mounts["notes"].engine.root, os.path.join(self.base, "notes"))

    def test_unlabeled_caps_ambiguous_with_multiple_shares(self):
        path = write_config(self.base)
        args = owner_args(
            self.owner_path,
            config=path,
            owner_key=None,
            owner_public_key=self.owner_identity.get_public_key().hex(),
            cap=["write=TOKEN"],
        )
        spool = Spool(os.path.join(self.base, "spool"))
        with self.assertRaises(ValueError):
            build_mounts(args, spool, _identity(1))

    def test_share_labeled_caps_bind_per_share(self):
        path = write_config(self.base)
        owner_authority = ShareAuthority("notes", self.owner_identity, salt=SALT)
        books_authority = ShareAuthority("books", self.owner_identity, salt=SALT)
        peer = _identity(2)
        owner_public_key_hex = self.owner_identity.get_public_key().hex()
        args = owner_args(
            self.owner_path,
            config=path,
            owner_key=None,
            owner_public_key=owner_public_key_hex,
            cap=[
                f"notes/write={owner_authority.mint(RELATION_WRITE, peer)}",
                f"notes/read={owner_authority.mint(RELATION_READ, peer)}",
                f"books/write={books_authority.mint(RELATION_WRITE, peer)}",
            ],
        )
        spool = Spool(os.path.join(self.base, "spool"))
        mounts, _, _ = build_mounts(args, spool, peer)
        # notes got read+write; books only write — minting read there fails
        from rrcp.auth import decode_cap

        cap = mounts["notes"].authority.mint(RELATION_WRITE, peer)
        self.assertEqual(decode_cap(cap).tuple.issuer, self.owner_identity.hash)
        with self.assertRaises(KeyError):
            mounts["books"].authority.mint(RELATION_READ, peer)

    def test_config_caps_merge_with_cli_precedence(self):
        path = os.path.join(self.base, "caps.conf")
        owner_authority = ShareAuthority("notes", self.owner_identity, salt=SALT)
        books_authority = ShareAuthority("books", self.owner_identity, salt=SALT)
        peer = _identity(2)
        notes_root = os.path.join(self.base, "notes")
        books_root = os.path.join(self.base, "books")
        os.makedirs(notes_root, exist_ok=True)
        os.makedirs(books_root, exist_ok=True)
        with open(path, "w") as handle:
            handle.write(
                "[caps]\n"
                f"read = {owner_authority.mint_grant('rrcp:sync:*', RELATION_READ, peer)}\n\n"
                "[share:notes]\nroot = " + notes_root + "\n\n"
                "[share:books]\nroot = " + books_root + "\n"
                f"caps = write={books_authority.mint(RELATION_WRITE, peer)}\n"
            )
        owner_public_key_hex = self.owner_identity.get_public_key().hex()
        args = owner_args(
            self.owner_path,
            config=path,
            owner_key=None,
            owner_public_key=owner_public_key_hex,
        )
        spool = Spool(os.path.join(self.base, "spool"))
        mounts, _, _ = build_mounts(args, spool, peer)
        # notes: only the global read cap — write minting fails
        mounts["notes"].authority.mint(RELATION_READ, peer)
        with self.assertRaises(KeyError):
            mounts["notes"].authority.mint(RELATION_WRITE, peer)
        # books: global read + the per-share write cap both apply
        mounts["books"].authority.mint(RELATION_READ, peer)
        mounts["books"].authority.mint(RELATION_WRITE, peer)
        # a CLI token overrides the config for its relation
        args2 = owner_args(
            self.owner_path,
            config=path,
            owner_key=None,
            owner_public_key=owner_public_key_hex,
            cap=[f"notes/write={owner_authority.mint(RELATION_WRITE, peer)}"],
        )
        mounts2, _, _ = build_mounts(args2, spool, peer)
        mounts2["notes"].authority.mint(RELATION_WRITE, peer)


class TwoShareConvergenceTests(unittest.TestCase):
    """Both shares converge between two multi-share nodes, under Dacar."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = self._tmp.name
        self.owner_identity, self.owner_hash = make_owner()
        self.alice_hash = _identity(1)
        self.bob_hash = _identity(4)

    def make_node(self, name, identity_hash):
        """One node mounting notes + books over one spool."""
        spool = Spool(os.path.join(self.base, f"spool-{name}"))
        mounts = {}
        for share in ("notes", "books"):
            share_root = os.path.join(self.base, f"{name}-{share}")
            os.makedirs(share_root, exist_ok=True)
            index = SyncIndex(share=share, root=share_root, node=name)
            engine = SyncEngine(index, share_root)
            authority = ShareAuthority(share, self.owner_identity, salt=SALT)
            mounts[share] = ShareMount(engine, authority)
        handlers = build_handlers(mounts, spool, identity_hash, now=NOW)
        policy = SharePolicy(
            self.owner_hash,
            salt=SALT,
            owner_public_key=self.owner_identity.sig_pub_bytes,
        )
        dispatcher = Dispatcher(spool, policy, handlers, now=NOW)
        return spool, mounts, dispatcher

    def test_both_shares_converge_and_unknown_share_rejected(self):
        spool_a, mounts_a, dispatcher_a = self.make_node("alice", self.alice_hash)
        spool_b, mounts_b, dispatcher_b = self.make_node("bob", self.bob_hash)

        # local edits in distinct paths, in both shares, on both sides
        edits = (
            (mounts_a["notes"], "alice-note.md", b"alice note"),
            (mounts_b["notes"], "bob-note.md", b"bob note"),
            (mounts_a["books"], "alice-book.md", b"alice book"),
            (mounts_b["books"], "bob-book.md", b"bob book"),
        )
        for mount, path, text in edits:
            doc = os.path.join(mount.engine.root, path)
            with open(doc, "wb") as handle:
                handle.write(text)
            os.utime(doc, (T0, T0))
            mount.engine.scan()

        # alice announces both shares toward bob (as the daemon loop does)
        for mount in mounts_a.values():
            spool_a.enqueue(
                manifest_envelope(mount.engine, mount.authority, self.alice_hash, self.bob_hash, now=NOW)
            )

        def exchange(spool_from, spool_to):
            moved = 0
            for envelope, path in spool_from.jobs("tx"):
                with open(path, "rb") as handle:
                    spool_to.receive(handle.read())
                os.remove(path)
                moved += 1
            return moved

        for _ in range(40):
            dispatcher_a.process_rx(sender_hash=self.bob_hash)
            dispatcher_b.process_rx(sender_hash=self.alice_hash)
            moved = exchange(spool_a, spool_b)
            moved += exchange(spool_b, spool_a)
            if not moved:
                break

        for share in ("notes", "books"):
            alice = mounts_a[share].engine
            bob = mounts_b[share].engine
            for path in ("alice-" + share[:-1] + ".md", "bob-" + share[:-1] + ".md"):
                self.assertIn(path, alice.index.entries)
                self.assertIn(path, bob.index.entries)
                self.assertEqual(
                    alice.index.entries[path].ver, bob.index.entries[path].ver
                )
                self.assertEqual(
                    open(os.path.join(alice.root, path), "rb").read(),
                    open(os.path.join(bob.root, path), "rb").read(),
                )
        # quiescence
        self.assertEqual(spool_a.jobs("tx"), [])
        self.assertEqual(spool_b.jobs("tx"), [])

        # a job for an unmounted share is rejected by the router
        authority = ShareAuthority("ghost", self.owner_identity, salt=SALT)
        ghost = Envelope(
            {
                "v": "1",
                "id": uuid.uuid4().hex[:8],
                "grade": "A",
                "src": self.alice_hash.hex(),
                "dst": self.bob_hash.hex(),
                "created": str(NOW),
                "ttl": str(DEFAULT_TTL),
                "cmd": "sync-manifest",
                "args": "share=ghost",
                "cap": authority.mint(RELATION_WRITE, self.alice_hash),
            },
            b"",
        )
        spool_b.receive(ghost.serialize())
        receipts = dispatcher_b.process_rx(sender_hash=self.alice_hash)
        self.assertEqual(receipts[0].status, "rejected")
        self.assertEqual(receipts[0].reason, "handler-error")
        # and it never created any state on bob
        self.assertNotIn("ghost", mounts_b)


if __name__ == "__main__":
    unittest.main()
