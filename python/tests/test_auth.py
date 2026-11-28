import unittest

import RNS

from tests.support import make_owner

from rrcp import (
    RELATION_READ,
    RELATION_WRITE,
    AuthorizationError,
    ShareAuthority,
    SharePolicy,
    decode_cap,
    encode_cap,
    owner_hash_from_public_key,
    required_relation,
    share_object,
)

SALT = bytes(range(32))


def _peer(seed):
    """A deterministic 16-byte peer identity hash."""
    return bytes(range(seed, seed + 16))


def _owner(seed=200):
    identity = RNS.Identity(create_keys=False)
    identity.load_private_key(bytes((seed + i) % 256 for i in range(64)))
    return identity, identity.hash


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
        owner_identity, owner_hash = _owner()
        authority = ShareAuthority("notes", owner_identity, salt=SALT)
        cap = authority.mint(RELATION_WRITE, _peer(3))
        operation = decode_cap(cap)
        self.assertEqual(operation.tuple.grantee, _peer(3))
        self.assertEqual(encode_cap(operation), cap)


class SharePolicyTests(unittest.TestCase):
    def setUp(self):
        self.owner_identity, self.owner_hash = _owner()
        self.policy = SharePolicy(
            self.owner_hash,
            salt=SALT,
            owner_public_key=self.owner_identity.sig_pub_bytes,
        )
        self.sender = _peer(3)
        self.authority = ShareAuthority("notes", self.owner_identity, salt=SALT)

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
        # mint with a foreign identity, register only the real owner key
        foreign = RNS.Identity()
        rogue = ShareAuthority("notes", foreign, salt=SALT)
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


class HexCapTests(unittest.TestCase):
    """§3.1 allows base64url-or-hex caps; hex is what the dacar CLI's
    ``grant --no-apply -o`` emits."""

    def setUp(self):
        self.owner_identity, self.owner_hash = _owner()
        self.authority = ShareAuthority("notes", self.owner_identity, salt=SALT)
        self.policy = SharePolicy(
            self.owner_hash,
            salt=SALT,
            owner_public_key=self.owner_identity.sig_pub_bytes,
        )
        self.sender = _peer(3)

    def test_hex_token_roundtrip(self):
        base64url_cap = self.authority.mint(RELATION_WRITE, self.sender)
        hex_cap = decode_cap(base64url_cap).to_payload().hex()
        # hex caps verify and authorize exactly like base64url ones
        self.policy.authorize("sync-delta", hex_cap, self.sender, "notes")
        self.policy.authorize("sync-delta", hex_cap.upper(), self.sender, "notes")

    def test_whitespace_around_token_tolerated(self):
        cap = self.authority.mint(RELATION_WRITE, self.sender)
        self.policy.authorize("sync-delta", f" {cap}\n", self.sender, "notes")


class ProvisionedCapsTests(unittest.TestCase):
    """Nodes that hold grants instead of the owner key."""

    def setUp(self):
        self.owner_identity, self.owner_hash = _owner()
        self.owner_authority = ShareAuthority("notes", self.owner_identity, salt=SALT)
        self.policy = SharePolicy(
            self.owner_hash,
            salt=SALT,
            owner_public_key=self.owner_identity.sig_pub_bytes,
        )
        self.grantee = _peer(4)

    def _caps(self, **relations):
        from rrcp import ProvisionedCaps, parse_caps

        unlabeled, _labeled = parse_caps(
            [f"{relation}={token}" for relation, token in relations.items()]
        )
        return ProvisionedCaps(
            self.owner_hash,
            SALT,
            self.owner_identity.sig_pub_bytes,
            self.grantee,
            share="notes",
            caps=unlabeled,
        )

    def test_provisioned_caps_mint_interface(self):
        token = self.owner_authority.mint(RELATION_WRITE, self.grantee)
        caps = self._caps(write=token)
        self.assertEqual(caps.mint(RELATION_WRITE, self.grantee), token)
        # the canned token authorizes on a receiver's policy
        self.policy.authorize("sync-delta", caps.mint(RELATION_WRITE, self.grantee), self.grantee, "notes")

    def test_missing_relation_cap_raises(self):
        caps = self._caps(write=self.owner_authority.mint(RELATION_WRITE, self.grantee))
        with self.assertRaises(KeyError):
            caps.mint(RELATION_READ, self.grantee)

    def test_wrong_grantee_token_fails_fast(self):
        # a token granting someone else must be rejected at provisioning
        # time, not produce jobs every receiver rejects
        stranger_token = self.owner_authority.mint(RELATION_WRITE, _peer(9))
        with self.assertRaises(ValueError):
            self._caps(write=stranger_token)

    def test_malformed_provision_rejected(self):
        from rrcp import parse_caps

        for value in ("write", "=token", "write=", "write=a write=b", "admin=token"):
            with self.assertRaises(ValueError):
                parse_caps([value])
        self.assertEqual(
            parse_caps(["read=a", "write=b"]), ({"read": "a", "write": "b"}, {})
        )
        # share-labeled provisions land in the labeled map; share names
        # are slugs so the "/" disambiguates
        self.assertEqual(
            parse_caps(["notes/read=a", "books/write=b", "execute=c"]),
            ({"execute": "c"}, {"notes": {"read": "a"}, "books": {"write": "b"}}),
        )

    def test_owner_hash_derivation_matches_rns(self):
        # the issuer hash is the RNS identity hash — the dacar CLI's
        # convention — so grant ops verify across both tools
        import hashlib

        self.assertEqual(
            owner_hash_from_public_key(self.owner_identity.get_public_key()),
            hashlib.sha256(self.owner_identity.get_public_key()).digest()[:16],
        )
        with self.assertRaises(ValueError):
            owner_hash_from_public_key(b"\x00" * 32)


if __name__ == "__main__":
    unittest.main()
