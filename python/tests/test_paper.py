"""Sealed LXMF paper message primitives — SPEC.md §9.

Unit tests for :mod:`rrcp.paper` (the ``cmd=lxm`` payload format) plus
byte-level interop against the upstream ``LXMF`` library's pack and
unpack paths, mirrored without a running Reticulum instance: sealing
uses identity-level encryption (the same X25519 ECDH + Fernet suite
``RNS.Destination.encrypt`` delegates to) so the singleton-free test
process still exercises the exact wire form.
"""

import os
import unittest

import RNS
import msgpack

try:
    import LXMF  # optional: the upstream-interop test only
except ImportError:  # pragma: no cover — not a runtime dependency
    LXMF = None
from rrcp import paper
from rrcp.paper import PaperError

T0 = 1700000000.0
DELTA = b"\x91\x01"  # arbitrary msgpack bytes; shape is irrelevant here


def upstream_style_seal(recipient, sender, title, content, fields=None, timestamp=T0):
    """Mirror LXMF.LXMessage.pack()'s PAPER branch without Reticulum.

    Identical arithmetic to the upstream library (verified by the
    interop tests): no ratchet is selected because none is configured.
    """
    dest_hash = paper.delivery_destination_hash(recipient)
    payload = [timestamp, title, content, fields if fields is not None else {}]
    packed_payload = msgpack.packb(payload)
    hashed_part = dest_hash + sender.hash + packed_payload
    message_hash = RNS.Identity.full_hash(hashed_part)
    signature = sender.sign(hashed_part + message_hash)
    packed = dest_hash + sender.hash + signature + packed_payload
    encrypted = recipient.encrypt(packed[16:])
    return packed[:16] + encrypted


class SealUnsealRoundTrip(unittest.TestCase):
    def setUp(self):
        self.recipient = RNS.Identity()
        self.recipient.create_keys()
        self.sender = RNS.Identity()
        self.sender.create_keys()

    def test_seal_unseal_round_trip(self):
        packet = paper.seal(
            self.recipient,
            self.sender,
            paper.TITLE_DACAR_DELTA,
            DELTA,
            {"via": "test"},
            timestamp=T0,
        )
        unsealed = paper.unseal(packet, self.recipient)
        self.assertEqual(unsealed.title, paper.TITLE_DACAR_DELTA)
        self.assertEqual(unsealed.content, DELTA)
        self.assertEqual(unsealed.fields, {"via": "test"})
        self.assertEqual(unsealed.source_hash, self.sender.hash)
        self.assertEqual(unsealed.dest_hash, paper.delivery_destination_hash(self.recipient))
        # the sender identity is unknown to this process: reported honestly
        self.assertIsNone(unsealed.signature_valid)

    def test_unseal_verifies_signature_with_resolver(self):
        packet = paper.seal(
            self.recipient,
            self.sender,
            paper.TITLE_DACAR_DELTA,
            DELTA,
            timestamp=T0,
        )
        unsealed = paper.unseal(packet, self.recipient, identity_resolver=lambda _: self.sender)
        self.assertTrue(unsealed.signature_valid)

        forged = bytearray(packet)
        # corrupt the signature (bytes 16..80 are the clear signature only
        # in the clear form; in the paper form flip a ciphertext byte)
        forged[40] ^= 0x01
        with self.assertRaises(PaperError):
            paper.unseal(bytes(forged), self.recipient)

    def test_uri_round_trip(self):
        uri = paper.seal_uri(
            self.recipient, self.sender, paper.TITLE_DACAR_DELTA, DELTA, timestamp=T0
        )
        self.assertTrue(uri.startswith("lxm://"))
        unsealed = paper.unseal(uri, self.recipient)
        self.assertEqual(unsealed.title, paper.TITLE_DACAR_DELTA)
        self.assertEqual(unsealed.content, DELTA)

    def test_wrong_recipient_fails_unseal(self):
        stranger = RNS.Identity()
        stranger.create_keys()
        packet = paper.seal(self.recipient, self.sender, paper.TITLE_DACAR_DELTA, DELTA, timestamp=T0)
        with self.assertRaises(PaperError):
            paper.unseal(packet, stranger)

    def test_malformed_payload_rejected(self):
        with self.assertRaises(PaperError):
            paper.unseal(b"short", self.recipient)
        with self.assertRaises(PaperError):
            paper.unseal(b"lxm://!!!not-base64!!!", self.recipient)

    def test_seal_needs_timestamp(self):
        with self.assertRaises(PaperError):
            paper.pack_lxmf(self.recipient, self.sender, "t", b"c")


class UpstreamInterop(unittest.TestCase):
    """Our container must byte-match the upstream LXMF library."""

    def setUp(self):
        self.recipient = RNS.Identity()
        self.recipient.create_keys()
        self.sender = RNS.Identity()
        self.sender.create_keys()

    def test_upstream_seal_our_unseal(self):
        """A packet sealed the upstream way unpacks through rrcp.paper."""
        packet = upstream_style_seal(
            self.recipient,
            self.sender,
            paper.TITLE_DACAR_DELTA,
            DELTA,
            {"n": 1},
            timestamp=T0,
        )
        unsealed = paper.unseal(packet, self.recipient, identity_resolver=lambda _: self.sender)
        self.assertEqual(unsealed.title, paper.TITLE_DACAR_DELTA)
        self.assertEqual(unsealed.content, DELTA)
        self.assertEqual(unsealed.fields, {"n": 1})
        self.assertTrue(unsealed.signature_valid)

    @unittest.skipUnless(LXMF, "LXMF not installed (upstream interop extra)")
    def test_our_seal_upstream_unpack(self):
        """A packet sealed by rrcp.paper unpacks through the upstream library."""
        packet = paper.seal(
            self.recipient,
            self.sender,
            paper.TITLE_DACAR_DELTA,
            DELTA,
            {"n": 2},
            timestamp=T0,
        )
        plaintext = self.recipient.decrypt(packet[16:])
        lxm = LXMF.LXMessage.unpack_from_bytes(packet[:16] + plaintext)
        self.assertEqual(lxm.title_as_string(), paper.TITLE_DACAR_DELTA)
        self.assertEqual(lxm.content, DELTA)
        self.assertEqual(lxm.get_fields(), {"n": 2})
        # upstream cannot recall this process's in-memory identity, so it
        # reports the signature unverified — validate manually over the
        # exact same signed_part the library derives
        plain_len = len(plaintext)
        packed_payload = plaintext[16 + 64 :]
        hashed_part = packet[:16] + plaintext[:16] + packed_payload
        message_hash = RNS.Identity.full_hash(hashed_part)
        self.assertTrue(self.sender.validate(lxm.signature, hashed_part + message_hash))

    def test_stamp_form_strips_cleanly(self):
        """A stamped payload (5-element msgpack array) unseals identically."""
        packet = paper.seal(
            self.recipient, self.sender, paper.TITLE_DACAR_DELTA, DELTA, timestamp=T0
        )
        # rebuild with a stamp appended to the payload, like upstream's
        # pack() does when a stamp cost is configured
        dest_hash = paper.delivery_destination_hash(self.recipient)
        stamped_payload = [T0, paper.TITLE_DACAR_DELTA, DELTA, {}, b"\x00" * 32]
        packed_payload = msgpack.packb(stamped_payload)
        hashed_part = dest_hash + self.sender.hash + packed_payload
        message_hash = RNS.Identity.full_hash(hashed_part)
        signature = self.sender.sign(hashed_part + message_hash)
        packed = dest_hash + self.sender.hash + signature + packed_payload
        stamped = packed[:16] + self.recipient.encrypt(packed[16:])
        unsealed = paper.unseal(stamped, self.recipient)
        self.assertEqual(unsealed.title, paper.TITLE_DACAR_DELTA)
        self.assertEqual(unsealed.content, DELTA)

    def test_pdu_size_budget(self):
        """A typical delta batch fits the §4.3 paper CLA 2 KB budget."""
        tokens = [b"\x92\x01\x02" * 1 for _ in range(6)]
        packet = paper.seal(
            self.recipient,
            self.sender,
            paper.TITLE_DACAR_BATCH,
            msgpack.packb(tokens),
            timestamp=T0,
        )
        self.assertLess(len(packet), 2048)


class FixtureParity(unittest.TestCase):
    """The committed paper fixtures reproduce byte-for-byte (§9)."""

    REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    FIXTURE_DIR = os.path.join(REPO, "javascript", "test", "fixtures")

    def _keys(self):
        keys = {}
        with open(os.path.join(self.FIXTURE_DIR, "paper-keys.txt")) as handle:
            for line in handle.read().splitlines():
                key, sep, value = line.partition("=")
                if sep:
                    keys[key] = value
        return keys

    def test_clear_fixture_reproduces_byte_for_byte(self):
        keys = self._keys()
        sender = RNS.Identity(create_keys=False)
        sender.load_private_key(bytes.fromhex(keys["sender_private_key"]))
        recipient = RNS.Identity(create_keys=False)
        recipient.load_private_key(bytes.fromhex(keys["recipient_private_key"]))
        delta = bytes.fromhex(keys["delta_hex"])
        packet = paper.pack_lxmf(
            recipient,
            sender,
            paper.TITLE_DACAR_DELTA,
            delta,
            {},
            float(keys["timestamp"]),
        )
        with open(os.path.join(self.FIXTURE_DIR, "paper-delta.lxm"), "rb") as handle:
            self.assertEqual(packet, handle.read())


if __name__ == "__main__":
    unittest.main()
