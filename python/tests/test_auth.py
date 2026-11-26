import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from rrcp import (
    RELATION_READ,
    RELATION_WRITE,
    AuthorizationError,
    ShareAuthority,
    SharePolicy,
    decode_cap,
    encode_cap,
    required_relation,
    share_object,
)

SALT = bytes(range(32))


def _peer(seed):
    """A deterministic 16-byte peer identity hash."""
    return bytes(range(seed, seed + 16))


def _owner(seed=200):
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(seed, seed + 32)))
    from cryptography.hazmat.primitives.hashes import SHA256, Hash

    digest = Hash(SHA256())
    digest.update(key.public_key().public_bytes_raw())
    return key, digest.finalize()[:16]


class RelationMappingTests(unittest.TestCase):
    def test_sync_verbs_map_to_relations(self):
        self.assertEqual(required_relation("sync-manifest"), RELATION_WRITE)
        self.assertEqual(required_relation("sync-delta"), RELATION_WRITE)
        self.assertEqual(required_relation("sync-pull"), RELATION_READ)

    def test_non_share_commands_are_unscoped(self):
        self.assertIsNone(required_relation("rrcp-ccs"))
        self.assertIsNone(required_relation("unknown-cmd"))

    def test_share_object_naming(self):
        self.assertEqual(share_object("notes"), "rrcp:sync:notes")


class CapabilityRoundtripTests(unittest.TestCase):
    def test_encode_decode_roundtrip(self):
        owner_key, owner_hash = _owner()
        authority = ShareAuthority("notes", owner_key, owner_hash, salt=SALT)
        cap = authority.mint(RELATION_WRITE, _peer(3))
        operation = decode_cap(cap)
        self.assertEqual(operation.tuple.grantee, _peer(3))
        self.assertEqual(encode_cap(operation), cap)


class SharePolicyTests(unittest.TestCase):
    def setUp(self):
        self.owner_key, self.owner_hash = _owner()
        self.policy = SharePolicy(
            self.owner_hash,
            salt=SALT,
            owner_public_key=self.owner_key.public_key().public_bytes_raw(),
        )
        self.sender = _peer(3)
        self.authority = ShareAuthority("notes", self.owner_key, self.owner_hash, salt=SALT)

    def test_write_cap_authorizes_delta_and_manifest(self):
        cap = self.authority.mint(RELATION_WRITE, self.sender)
        self.policy.authorize("sync-delta", cap, self.sender, "notes")
        self.policy.authorize("sync-manifest", cap, self.sender, "notes")

    def test_read_cap_authorizes_pull(self):
        cap = self.authority.mint(RELATION_READ, self.sender)
        self.policy.authorize("sync-pull", cap, self.sender, "notes")

    def test_missing_cap_rejected(self):
        with self.assertRaises(AuthorizationError):
            self.policy.authorize("sync-delta", "", self.sender, "notes")

    def test_malformed_cap_rejected(self):
        for garbage in ("not-a-token", "!!!!", "aGVsbG8="):
            with self.assertRaises(AuthorizationError):
                self.policy.authorize("sync-delta", garbage, self.sender, "notes")

    def test_unsigned_or_foreign_key_cap_rejected(self):
        # mint with a foreign key, register only the real owner key
        foreign = Ed25519PrivateKey.generate()
        rogue = ShareAuthority("notes", foreign, self.owner_hash, salt=SALT)
        cap = rogue.mint(RELATION_WRITE, self.sender)
        with self.assertRaises(AuthorizationError):
            self.policy.authorize("sync-delta", cap, self.sender, "notes")

    def test_wrong_relation_rejected(self):
        read_cap = self.authority.mint(RELATION_READ, self.sender)
        with self.assertRaises(AuthorizationError):
            self.policy.authorize("sync-delta", read_cap, self.sender, "notes")

    def test_wrong_share_rejected(self):
        cap = self.authority.mint(RELATION_WRITE, self.sender)
        with self.assertRaises(AuthorizationError):
            self.policy.authorize("sync-delta", cap, self.sender, "books")

    def test_ungranted_peer_rejected(self):
        cap = self.authority.mint(RELATION_WRITE, _peer(9))
        with self.assertRaises(AuthorizationError):
            self.policy.authorize("sync-delta", cap, self.sender, "notes")

    def test_read_write_scope_requires_separate_caps(self):
        # spec scope=rrcp:sync:notes:rw means the holder of both grants;
        # each envelope carries the cap for the relation its cmd needs
        self.policy.authorize(
            "sync-pull", self.authority.mint(RELATION_READ, self.sender), self.sender, "notes"
        )
        self.policy.authorize(
            "sync-delta", self.authority.mint(RELATION_WRITE, self.sender), self.sender, "notes"
        )

    def test_revocation_beats_replayed_grant(self):
        grant = self.authority.mint(RELATION_WRITE, self.sender)
        self.policy.authorize("sync-delta", grant, self.sender, "notes")
        revoke = self.authority.revoke(RELATION_WRITE, self.sender)
        # revocations propagate as policy updates, not job capabilities
        self.policy.apply_policy(revoke)
        # replaying the older grant after the newer revoke must fail
        with self.assertRaises(AuthorizationError):
            self.policy.authorize("sync-delta", grant, self.sender, "notes")

    def test_revoke_token_is_not_a_job_capability(self):
        revoke = self.authority.revoke(RELATION_WRITE, self.sender)
        with self.assertRaises(AuthorizationError):
            self.policy.authorize("sync-delta", revoke, self.sender, "notes")


if __name__ == "__main__":
    unittest.main()
