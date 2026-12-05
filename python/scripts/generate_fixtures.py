"""Generate cross-language parity fixtures (§3, §6.1, §6.2).

Writes byte-identical test fixtures for the JavaScript port into
``javascript/test/fixtures/``:

* ``share-notes.ndb`` — a §6.1 share index
* ``sync-delta.bin`` — a §6.2 delta stream (two files + a tombstone)
* ``envelope-delta.rrcp`` — a §3 envelope with a deterministic Dacar cap

Everything is deterministic: fixed digests, timestamps, RNS identity seed, and
HLC clock, so re-running the generator reproduces the committed bytes
byte-for-byte (guarded by ``tests/test_fixtures.py``).
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import RNS
import msgpack

from rrcp import Envelope, RELATION_WRITE, ShareAuthority
from rrcp import paper
from rrcp.custody import build_record, ccs_payload, report_payload
from rrcp.sync.delta import DeltaWriter
from rrcp.sync.index import FileEntry, SyncIndex

FIXTURE_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "..",
    "javascript",
    "test",
    "fixtures",
)

SALT = bytes(range(32))
PEER = bytes(range(3, 19))


class _FixedClock:
    def now(self):
        return 1795679520 << 16


def _owner():
    identity = RNS.Identity(create_keys=False)
    identity.load_private_key(bytes((200 + i) % 256 for i in range(64)))
    return identity, identity.hash


def _entry(path, sha256, mtime, size, ver):
    return FileEntry(path=path, sha256=sha256, mtime=mtime, size=size, ver=ver)


def _share_index():
    return SyncIndex(
        share="notes",
        root="/notes",
        node="tdeck",
        seq=42,
        max_file_bytes=65536,
        ignore=(".*", "*.tmp", "*.sync-conflict-*"),
        entries={
            "gear/anchor-watch.md": _entry(
                "gear/anchor-watch.md",
                "9a1f000000000000000000000000000000000000000000000000000000000000",
                1795679000,
                1420,
                {"tdeck": 12, "lilleoe": 8},
            ),
            "logbook/2026-11-26.md": _entry(
                "logbook/2026-11-26.md",
                "3c8b000000000000000000000000000000000000000000000000000000000000",
                1795679410,
                2890,
                {"tdeck": 13, "lilleoe": 8},
            ),
            # real-world note names: spaces and unicode must survive the
            # wire format byte-exactly
            "My Notes/Zettelkästen ✓.md": _entry(
                "My Notes/Zettelkästen ✓.md",
                "5e5e000000000000000000000000000000000000000000000000000000000000",
                1795679500,
                7,
                {"tdeck": 1},
            ),
        },
    )


def generate(base):
    os.makedirs(base, exist_ok=True)

    # §6.1 share index
    with open(os.path.join(base, "share-notes.ndb"), "wb") as handle:
        handle.write(_share_index().serialize().encode("utf-8"))

    # §6.2 delta stream: two files (one with tricky binary content) + tombstone
    writer = DeltaWriter()
    writer.add_file(
        "gear/anchor-watch.md",
        b"# Anchor watch\n\n" + bytes(range(256)) + b"\n#! rncp-del path=fake.md mtime=0 ver=x:0\n",
        mtime=1795679000,
        ver={"tdeck": 12, "lilleoe": 8},
    )
    writer.add_file(
        "logbook/2026-11-26.md",
        b"Made way to Lill\xd6\xe9 under double-reefed main.\n",
        mtime=1795679410,
        ver={"tdeck": 13, "lilleoe": 8},
    )
    writer.add_file(
        "My Notes/Zettelk\u00e4sten \u2713.md",
        "K\u00e4ytt\u00f6\u00e4.\n".encode(),
        mtime=1795679500,
        ver={"tdeck": 1},
    )
    writer.add_deletion("old draft final.md", mtime=1795679600, ver={"tdeck": 15, "lilleoe": 8})
    with open(os.path.join(base, "sync-delta.bin"), "wb") as handle:
        handle.write(writer.getvalue())

    # §3.1 capability grant — everything a C++/JS SharePolicy needs to
    # verify and authorize the token, plus the owner key material so a
    # port can re-mint and compare byte-identity (deterministic Ed25519 +
    # fixed HLC clock make the token reproducible)
    owner_identity, owner_hash = _owner()
    authority = ShareAuthority("notes", owner_identity, salt=SALT, clock=_FixedClock())
    grant = {
        "salt": SALT.hex(),
        "owner_private_key": owner_identity.sig_prv.private_bytes().hex(),
        "owner_public_key": owner_identity.sig_pub_bytes.hex(),
        "owner_public_key_full": owner_identity.get_public_key().hex(),
        "owner_hash": owner_hash.hex(),
        "grantee": PEER.hex(),
        "object": "rrcp:sync:notes",
        "relation": RELATION_WRITE,
        "token": authority.mint(RELATION_WRITE, PEER),
    }
    with open(os.path.join(base, "cap-grant.txt"), "w") as handle:
        for key, value in grant.items():
            handle.write(f"{key}={value}\n")

    # §3 envelope with the same deterministic Dacar cap token
    envelope = Envelope(
        {
            "v": "1",
            "id": "019a4f12",
            "grade": "G",
            "src": "4d12e890aabbccdd1122334455667788",
            "dst": "8f3a1c9b2e4d7011aabbccddeeff0011",
            "created": "1795679520",
            "ttl": "3628800",
            "flags": "custody,report-del",
            "cmd": "sync-delta",
            "args": "share=notes base_seq=41 new_seq=42",
            "cap": authority.mint(RELATION_WRITE, PEER),
        },
        b"\x00\x01manifest payload bytes\xff\x00tail",
    )
    with open(os.path.join(base, "envelope-delta.rrcp"), "wb") as handle:
        handle.write(envelope.serialize())

    # §4.2 Compressed Custody Signal — deterministic administrative record
    # (grade 0, infrastructure cap placeholder, no flags)
    ccs = build_record(
        "rrcp-ccs",
        "4d12e890aabbccdd1122334455667788",
        "8f3a1c9b2e4d7011aabbccddeeff0011",
        ccs_payload(
            ["019a4f12", "019a4f13"],
            [("019a4f14", "cap-denied")],
        ),
        1795679520,
        604800,
    )
    ccs.fields["id"] = "cc000001"
    with open(os.path.join(base, "custody-ccs.rrcp"), "wb") as handle:
        handle.write(ccs.serialize())

    # §3.1 disposition report — same conventions as the CCS
    report = build_record(
        "rrcp-report",
        "4d12e890aabbccdd1122334455667788",
        "8f3a1c9b2e4d7011aabbccddeeff0011",
        report_payload("019a4f12", "delivered"),
        1795679520,
        604800,
    )
    report.fields["id"] = "cc000002"
    with open(os.path.join(base, "custody-report.rrcp"), "wb") as handle:
        handle.write(report.serialize())

    # §9 paper container — the DETERMINISTIC clear LXMF packet (the
    # ephemeral X25519 seal itself is not reproducible, so the committed
    # fixture is the clear form; ports verify the Ed25519 signature and
    # unpack the payload against these bytes, then round-trip their own
    # seal with the pinned recipient key). Fixed identities, fixed
    # timestamp, deterministic Ed25519 → byte-identical on every run.
    # The private keys are clamped X25519 scalars (RFC 7748: bits 0..2 of
    # byte 0 clear, bit 254 set, bit 255 clear): the microReticulum C++
    # port's Curve25519::eval does not clamp the scalar at use, so only
    # pre-clamped key material derives the same public key in both
    # implementations. Ed25519 seeds need no clamping.
    def _clamped(sixty_four):
        blob = bytearray(sixty_four)
        blob[0] &= 0xF8
        blob[31] = (blob[31] & 0x7F) | 0x40
        return bytes(blob)

    paper_sender = RNS.Identity(create_keys=False)
    paper_sender.load_private_key(_clamped(bytes(range(64))))
    paper_recipient = RNS.Identity(create_keys=False)
    paper_recipient.load_private_key(_clamped(bytes((i * 7 + 3) % 256 for i in range(64))))
    paper_delta = bytes((i * 13 + 5) % 256 for i in range(170))  # typical §5.3 size
    paper_timestamp = 1795679520.0
    clear_delta = paper.pack_lxmf(
        paper_recipient,
        paper_sender,
        paper.TITLE_DACAR_DELTA,
        paper_delta,
        {},
        paper_timestamp,
    )
    batch = [
        bytes((i * 13 + 5) % 256 for i in range(170)),
        bytes((i * 11 + 9) % 256 for i in range(170)),
    ]
    clear_batch = paper.pack_lxmf(
        paper_recipient,
        paper_sender,
        paper.TITLE_DACAR_BATCH,
        msgpack.packb(batch),
        {},
        paper_timestamp,
    )
    with open(os.path.join(base, "paper-delta.lxm"), "wb") as handle:
        handle.write(clear_delta)
    with open(os.path.join(base, "paper-batch.lxm"), "wb") as handle:
        handle.write(clear_batch)
    keys = {
        "sender_private_key": paper_sender.get_private_key().hex(),
        "sender_public_key": paper_sender.get_public_key().hex(),
        "sender_identity_hash": paper_sender.hash.hex(),
        "recipient_private_key": paper_recipient.get_private_key().hex(),
        "recipient_public_key": paper_recipient.get_public_key().hex(),
        "recipient_identity_hash": paper_recipient.hash.hex(),
        "recipient_delivery_destination_hash": paper.delivery_destination_hash(
            paper_recipient
        ).hex(),
        "title": paper.TITLE_DACAR_DELTA,
        "batch_title": paper.TITLE_DACAR_BATCH,
        "timestamp": str(paper_timestamp),
        "delta_hex": paper_delta.hex(),
        "batch_delta_1_hex": batch[0].hex(),
        "batch_delta_2_hex": batch[1].hex(),
    }
    with open(os.path.join(base, "paper-keys.txt"), "w") as handle:
        for key, value in keys.items():
            handle.write(f"{key}={value}\n")


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else FIXTURE_DIR
    generate(target)
    print(f"fixtures written to {target}")
