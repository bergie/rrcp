"""Sneakernet exchange — SPEC.md §4.3.

Covers the removable-media CLA end to end: the two-phase mount
operation (unload with dst-addressed ingest, load with grade/ETA/ledger
policy), custody retention awaiting the return CCS, media GC, junk
consumption, and a full bidirectional no-transport convergence round
trip where a courier stick carries the §6.2 verb loop between two
never-connected nodes — every job under Dacar enforcement, dispatched
with ``bearer=sneakernet``.
"""

import hashlib
import os
import tempfile
import unittest
from types import SimpleNamespace

from rrcp import Dispatcher, Envelope, SharePolicy, Spool
from rrcp.auth import ShareAuthority
from rrcp.cli import ShareMount, build_handlers, manifest_envelope
from rrcp.sneakernet import Exchange, in_dir, ledger_dir
from rrcp.sync.engine import SyncEngine
from rrcp.sync.index import SyncIndex
from tests.support import make_owner

SALT = bytes(range(32))
T0 = 1795679000
NOW = T0 + 60


def _identity(seed):
    return bytes(range(seed, seed + 16))


class SimpleNode:
    """One sneakernet node: spool + share engine + dispatcher."""

    def __init__(self, spool, engine, authority, exchange):
        self.spool = spool
        self.engine = engine
        self.authority = authority
        self.exchange = exchange


class BaseNodeTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = self._tmp.name
        self.owner_identity, self.owner_hash = make_owner()
        self.alice_hash = _identity(1)
        self.bob_hash = _identity(4)

    def make_node(self, name, identity_hash):
        spool = Spool(os.path.join(self.base, f"spool-{name}"))
        share_root = os.path.join(self.base, f"share-{name}")
        os.makedirs(share_root, exist_ok=True)
        index = SyncIndex(share="notes", root=share_root, node=name)
        engine = SyncEngine(index, share_root, now=NOW)
        authority = ShareAuthority("notes", self.owner_identity, salt=SALT)
        mounts = {"notes": ShareMount(engine, authority)}
        handlers = build_handlers(mounts, spool, identity_hash, now=NOW)
        policy = SharePolicy(
            self.owner_hash,
            salt=SALT,
            owner_public_key=self.owner_identity.sig_pub_bytes,
        )
        dispatcher = Dispatcher(spool, policy, handlers, now=NOW)
        exchange = Exchange(spool, dispatcher, self_hashes=(identity_hash,), now=NOW)
        return SimpleNode(spool, engine, authority, exchange)

    def edit(self, node, path, text):
        doc = os.path.join(node.engine.root, path)
        os.makedirs(os.path.dirname(doc), exist_ok=True)
        with open(doc, "wb") as handle:
            handle.write(text)
        os.utime(doc, (T0, T0))
        node.engine.scan()

    def stick(self):
        path = os.path.join(self.base, "stick")
        os.makedirs(path, exist_ok=True)
        return path

    def envelope(self, dst, cmd="sync-manifest", payload=b"", grade="A", **overrides):
        fields = {
            "v": "1",
            "id": os.urandom(4).hex(),
            "grade": grade,
            "src": self.alice_hash.hex(),
            "dst": dst.hex(),
            "created": str(NOW),
            "ttl": str(604800),
            "cmd": cmd,
            "args": "share=notes",
            "cap": "x",
        }
        fields.update(overrides)
        return Envelope(fields, payload)


class RoundTripTests(BaseNodeTestCase):
    """A courier stick closes the full §6.2 verb loop between islands."""

    def test_bidirectional_convergence_via_stick(self):
        alice = self.make_node("alice", self.alice_hash)
        bob = self.make_node("bob", self.bob_hash)
        self.edit(alice, "gear/anchor-watch.md", b"alice note")
        self.edit(bob, "logbook/day-1.md", b"bob note")

        # both sides announce their manifests before the first trip, as
        # the daemon loop would on its scan interval
        alice.spool.enqueue(
            manifest_envelope(alice.engine, alice.authority, self.alice_hash, self.bob_hash, now=NOW)
        )
        bob.spool.enqueue(
            manifest_envelope(bob.engine, bob.authority, self.bob_hash, self.alice_hash, now=NOW)
        )

        mount = self.stick()
        moved_any = False
        for _ in range(20):
            unloaded_a, loaded_a = alice.exchange.sync(mount)
            unloaded_b, loaded_b = bob.exchange.sync(mount)
            moved = (
                len(unloaded_a.ingested)
                + len(loaded_a.loaded)
                + len(unloaded_b.ingested)
                + len(loaded_b.loaded)
            )
            if moved:
                moved_any = True
            if not moved:
                break

        self.assertTrue(moved_any)
        for node in (alice, bob):
            for path, text in (
                ("gear/anchor-watch.md", b"alice note"),
                ("logbook/day-1.md", b"bob note"),
            ):
                self.assertIn(path, node.engine.index.entries)
                self.assertEqual(
                    open(os.path.join(node.engine.root, path), "rb").read(), text
                )
        self.assertEqual(
            alice.engine.index.entries["gear/anchor-watch.md"].ver,
            bob.engine.index.entries["gear/anchor-watch.md"].ver,
        )

        # quiescence: another courier visit moves nothing
        unloaded, loaded = alice.exchange.sync(mount)
        self.assertEqual(unloaded.ingested, [])
        self.assertEqual(loaded.loaded, [])

        # the sneakernet bearer is recorded in the §5 accounting log
        xferlog = open(os.path.join(bob.spool.root, "state", "xferlog")).read()
        self.assertIn(" sneakernet ", xferlog)

    def test_duplicate_remount_deduplicated(self):
        alice = self.make_node("alice", self.alice_hash)
        bob = self.make_node("bob", self.bob_hash)
        self.edit(alice, "gear/anchor-watch.md", b"alice note")
        alice.spool.enqueue(
            manifest_envelope(alice.engine, alice.authority, self.alice_hash, self.bob_hash, now=NOW)
        )
        mount = self.stick()
        alice.exchange.sync(mount)
        carried_name = sorted(os.listdir(in_dir(mount)))[0]
        with open(os.path.join(in_dir(mount), carried_name), "rb") as handle:
            carried = handle.read()

        first, _ = bob.exchange.sync(mount)
        self.assertEqual([r.status for r in first.receipts], ["delivered"])
        # a manifest only triggers a pull; the path lands via its delta
        self.assertEqual(first.receipts[0].cmd, "sync-manifest")

        # the courier re-inserts the same stick at bob before departing:
        # replay protection consumes the envelope as a duplicate
        with open(os.path.join(in_dir(mount), carried_name), "wb") as handle:
            handle.write(carried)
        second, _ = bob.exchange.sync(mount)
        self.assertEqual([r.status for r in second.receipts], ["duplicate"])
        self.assertEqual(len(second.receipts), 1)

    def test_custody_retained_until_return_trip(self):
        alice = self.make_node("alice", self.alice_hash)
        bob = self.make_node("bob", self.bob_hash)
        job = self.envelope(
            self.bob_hash, cmd="sync-delta", payload=b"delta", grade="G", flags="custody"
        )
        alice.spool.enqueue(job)

        mount = self.stick()
        _, loaded = alice.exchange.sync(mount)
        self.assertEqual(loaded.loaded, [job.id])
        self.assertEqual(loaded.custody, [job.id])
        # custody retention: the local copy waits for the return CCS (§4.2)
        self.assertEqual(alice.spool.jobs("tx"), [])
        self.assertEqual(len(os.listdir(os.path.join(alice.spool.root, "custody"))), 1)

        _, _ = bob.exchange.sync(mount)

        # when alice re-queues the identical job (custody retry), bob's
        # ingest ledger on the stick prevents re-offering it
        alice.spool.enqueue(job)
        _, loaded = alice.exchange.sync(mount)
        self.assertEqual(loaded.loaded, [])
        self.assertEqual(loaded.skipped_ledger, 1)
        self.assertEqual(os.listdir(in_dir(mount)), [])


class MediaPolicyTests(BaseNodeTestCase):
    """Grade, ETA, budget, and addressing policies of the load phase."""

    def make_relay(self, **exchange_args):
        # the relay itself is a third island; jobs addressed to bob_hash
        # are down-route cargo for these policy tests
        spool = Spool(os.path.join(self.base, "relay-spool"))
        exchange = Exchange(
            spool, None, self_hashes=(_identity(2),), now=NOW, **exchange_args
        )
        return spool, exchange

    def test_eta_skips_jobs_expiring_in_transit(self):
        spool, exchange = self.make_relay()
        doomed = self.envelope(self.bob_hash, ttl="3600")
        spool.enqueue(doomed)
        mount = self.stick()
        result = exchange.load(mount, eta_seconds=7200)
        self.assertEqual(result.loaded, [])
        self.assertEqual(result.skipped_eta, 1)
        self.assertEqual(len(spool.jobs("tx")), 1)  # untouched for a faster bearer
        # without the ETA the same job loads
        result = exchange.load(mount)
        self.assertEqual(result.loaded, [doomed.id])

    def test_grade_policy_skips_bulk_over_max_grade(self):
        spool, exchange = self.make_relay(max_grade="G")
        bulk = self.envelope(self.bob_hash, cmd="sync-delta", payload=b"x" * 10, grade="W")
        normal = self.envelope(self.bob_hash, cmd="sync-delta", payload=b"y", grade="G")
        spool.enqueue(bulk)
        spool.enqueue(normal)
        result = exchange.load(self.stick())
        self.assertEqual(result.loaded, [normal.id])
        self.assertEqual(result.skipped_grade, 1)
        self.assertEqual([e.id for e, _ in spool.jobs("tx")], [bulk.id])

    def test_budget_skips_jobs_over_media_capacity(self):
        spool, exchange = self.make_relay()
        big = self.envelope(self.bob_hash, cmd="sync-delta", payload=b"x" * 100, grade="G")
        small = self.envelope(self.bob_hash, cmd="sync-delta", payload=b"ok", grade="G")
        spool.enqueue(big)
        spool.enqueue(small)
        # the §4.1 budget covers the whole envelope, header included
        exchange.max_bytes = len(small.serialize())
        result = exchange.load(self.stick())
        self.assertEqual(result.loaded, [small.id])
        self.assertEqual(result.skipped_budget, 1)

    def test_foreign_destination_left_for_later_hop(self):
        spool, exchange = self.make_relay()
        elsewhere = _identity(9)
        job = self.envelope(elsewhere, cmd="sync-delta", payload=b"x", grade="G")
        spool.enqueue(job)
        mount = self.stick()
        _, loaded = exchange.sync(mount)
        self.assertEqual(loaded.loaded, [job.id])
        # not addressed to this relay: the unload leaves it riding the stick
        self.assertEqual(os.listdir(in_dir(mount)), [job.filename])

    def test_expired_media_job_deleted(self):
        spool, exchange = self.make_relay()
        mount = self.stick()
        os.makedirs(in_dir(mount), exist_ok=True)
        stale = self.envelope(self.bob_hash, created=str(T0 - 100), ttl="50")
        with open(os.path.join(in_dir(mount), stale.filename), "wb") as handle:
            handle.write(stale.serialize())
        result = exchange.load(mount)
        self.assertEqual(result.expired, 1)
        self.assertEqual(os.listdir(in_dir(mount)), [])


class JunkTests(BaseNodeTestCase):
    def test_junk_consumed_and_valid_neighbors_ingested(self):
        spool = Spool(os.path.join(self.base, "spool"))
        exchange = Exchange(spool, None, self_hashes=(self.bob_hash,), now=NOW)
        mount = self.stick()
        os.makedirs(in_dir(mount), exist_ok=True)
        with open(os.path.join(in_dir(mount), "garbage.rrcp"), "wb") as handle:
            handle.write(b"this is not an envelope\n\nat all")
        # a stray non-envelope file is ignored, not consumed
        with open(os.path.join(in_dir(mount), "README.txt"), "wb") as handle:
            handle.write(b"courier notes")
        good = self.envelope(self.bob_hash)
        with open(os.path.join(in_dir(mount), good.filename), "wb") as handle:
            handle.write(good.serialize())

        result = exchange.unload(mount)
        self.assertEqual(result.junk, 1)
        self.assertEqual(result.ingested, [good.id])
        self.assertEqual(os.listdir(in_dir(mount)), ["README.txt"])
        self.assertEqual([e.id for e, _ in spool.jobs("rx")], [good.id])
        # the ingest ledger records the digest of the carried bytes
        marker = hashlib.sha256(good.serialize()).hexdigest()
        self.assertTrue(os.path.exists(os.path.join(ledger_dir(mount), marker)))


class CliTests(BaseNodeTestCase):
    def test_help_exits_zero(self):
        from rrcp.sneakernet import main

        with self.assertRaises(SystemExit) as ctx:
            main(["--help"])
        self.assertEqual(ctx.exception.code, 0)

    def test_share_sources_mutually_exclusive(self):
        from rrcp.sneakernet import main

        with self.assertRaises(SystemExit) as ctx:
            main(
                [
                    "/mnt/stick", "--spool", "/tmp/x", "--share", "notes",
                    "--share-root", "/tmp/y", "--config", "/tmp/rrcpd.conf",
                    "--node", "n", "--identity", "/tmp/i",
                    "--owner-key", "/tmp/k", "--salt", "00",
                ]
            )
        self.assertEqual(ctx.exception.code, 2)

    def test_invalid_grade_rejected(self):
        from rrcp.sneakernet import main

        with self.assertRaises(SystemExit) as ctx:
            main(
                [
                    "/mnt/stick", "--spool", "/tmp/x", "--share", "notes",
                    "--share-root", "/tmp/y", "--node", "n",
                    "--identity", "/tmp/i", "--owner-key", "/tmp/k",
                    "--salt", "00", "--max-grade", "ZZ",
                ]
            )
        self.assertEqual(ctx.exception.code, 2)

    def test_invalid_for_hash_rejected(self):
        from rrcp.sneakernet import main

        with self.assertRaises(SystemExit) as ctx:
            main(
                [
                    "/mnt/stick", "--spool", "/tmp/x", "--share", "notes",
                    "--share-root", "/tmp/y", "--node", "n",
                    "--identity", "/tmp/i", "--owner-key", "/tmp/k",
                    "--salt", "00", "--for", "zzzz",
                ]
            )
        self.assertEqual(ctx.exception.code, 2)

    def test_mount_command_end_to_end(self):
        """Two standalone islands converge through the real CLI only."""
        import contextlib
        import io

        import RNS

        from rrcp.sneakernet import main as sneakernet_main

        # harbor: an ordinary directory with a note; no daemon anywhere
        harbor_root = os.path.join(self.base, "harbor-notes")
        os.makedirs(os.path.join(harbor_root, "gear"), exist_ok=True)
        with open(os.path.join(harbor_root, "gear/anchor-watch.md"), "wb") as handle:
            handle.write(b"alice note")
        os.utime(os.path.join(harbor_root, "gear/anchor-watch.md"), (T0, T0))

        owner_path = os.path.join(self.base, "owner.identity")
        self.owner_identity.to_file(owner_path)
        harbor_identity = RNS.Identity(create_keys=False)
        harbor_identity.load_private_key(bytes(range(128, 192)))
        harbor_identity_path = os.path.join(self.base, "harbor.identity")
        harbor_identity.to_file(harbor_identity_path)
        boat_identity = RNS.Identity(create_keys=False)
        boat_identity.load_private_key(bytes(range(64, 128)))
        boat_identity_path = os.path.join(self.base, "boat.identity")
        boat_identity.to_file(boat_identity_path)
        boat_root = os.path.join(self.base, "boat-notes")
        os.makedirs(boat_root, exist_ok=True)

        harbor_argv = [
            "--spool", os.path.join(self.base, "spool-harbor"),
            "--share", "notes", "--share-root", harbor_root,
            "--node", "harbor", "--identity", harbor_identity_path,
            "--owner-key", owner_path, "--salt", SALT.hex(),
        ]
        boat_argv = [
            "--spool", os.path.join(self.base, "spool-boat"),
            "--share", "notes", "--share-root", boat_root,
            "--node", "boat", "--identity", boat_identity_path,
            "--owner-key", owner_path, "--salt", SALT.hex(),
        ]
        mount = self.stick()

        # departure: --for aims the trip at the boat's identity hash and
        # queues the manifest plus the changed content itself
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            self.assertEqual(
                sneakernet_main([mount, *harbor_argv, "--for", boat_identity.hash.hex()]), 0
            )
        self.assertIn("loaded 2", stdout.getvalue())  # manifest + push delta
        self.assertEqual(len(os.listdir(in_dir(mount))), 2)

        # arrival on the boat: one mount applies the note and answers
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            self.assertEqual(sneakernet_main([mount, *boat_argv]), 0)
        self.assertIn(" sneakernet ", open(os.path.join(self.base, "spool-boat", "state", "xferlog")).read())
        self.assertEqual(
            open(os.path.join(boat_root, "gear/anchor-watch.md"), "rb").read(), b"alice note"
        )
        # the boat's sync-pull and no_ack manifest replies ride the stick home
        self.assertEqual(len(os.listdir(in_dir(mount))), 2)

        # return visit at the harbor closes the loop
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            self.assertEqual(sneakernet_main([mount, *harbor_argv]), 0)
        # a second trip with nothing new ships only the fresh manifest
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            self.assertEqual(
                sneakernet_main([mount, *harbor_argv, "--for", boat_identity.hash.hex()]), 0
            )
        self.assertIn("loaded 1", stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
