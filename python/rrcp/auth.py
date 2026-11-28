"""Dacar-backed capability enforcement — SPEC.md §3.1 ``cap`` and §5.

Every sync share is a Dacar object named ``rrcp:sync:<share>`` with two
relations: ``read`` (pull files from the share) and ``write`` (push
manifests and deltas into the share). A share's owner issues signed Dacar
``GRANT`` operations to peer identity hashes; the msgpack transport
payload of the signed operation travels in the envelope ``cap`` header as
a base64url token, exactly as the spec's "base64url-or-hex dacar token"
allows.

Receivers enforce without any bypass: the token must unpack, its
signature must verify against the node's keyring, and the grant chain
must evaluate ALLOW on the receiver's replicated Dacar state for the
(object, relation, sender) triple. Because verified operations are
applied into the receiver's CRDT state, capabilities keep working across
nodes that have never seen the grant before — the offline-first property
the spool protocol depends on.
"""

import base64
import binascii

from dacar.config import Config
from dacar.crdt import StateVector
from dacar.engine import Engine
from dacar.hlc import Clock
from dacar.namespace import NamespaceHasher, SALT_SIZE
from dacar.operation import Action, Operation
from dacar.tuple import Tuple
from dacar.verifier import Keyring, verify_operation

#: Prefix of the Dacar object label for every synced share (§3.1 ``args``).
SYNC_OBJECT_PREFIX = "rrcp:sync"

#: Prefix of the Dacar object label for remote-execution commands: a node
#: must hold an ``execute`` grant on ``rrcp:cmd:<cmd>`` to invoke it.
CMD_OBJECT_PREFIX = "rrcp:cmd"

#: Relation for pulling files from a share (SPEC.md §6.2 ``sync-pull``).
RELATION_READ = "read"

#: Relation for pushing manifests and deltas into a share (§6.2).
RELATION_WRITE = "write"

#: Relation for invoking a remote-execution command.
RELATION_EXECUTE = "execute"

#: Relation each share-scoped ``cmd`` requires (SPEC.md §5 scope examples).
_RELATION_BY_CMD = {
    "sync-manifest": RELATION_WRITE,
    "sync-delta": RELATION_WRITE,
    "sync-pull": RELATION_READ,
}

#: Administrative records (custody signals, disposition reports) that ride
#: the protocol itself and are not user-invokable commands.
INFRASTRUCTURE_COMMANDS = frozenset(("rrcp-ccs", "rrcp-report"))


class AuthorizationError(PermissionError):
    """A job's ``cap`` token is missing, malformed, or does not authorize it."""


def share_object(share):
    """Return the Dacar object label for *share* (e.g. ``rrcp:sync:notes``)."""
    return f"{SYNC_OBJECT_PREFIX}:{share}"


def required_relation(cmd):
    """Return the share relation *cmd* requires, or None if not share-scoped."""
    return _RELATION_BY_CMD.get(cmd)


def authorization_target(cmd, args):
    """Return ``(object_id, relation)`` *cmd* must be authorized for.

    Sync verbs authorize against ``rrcp:sync:<share>`` with the relation
    the verb needs; every other user command authorizes against
    ``rrcp:cmd:<cmd>`` with ``execute``; infrastructure records (custody
    signals, disposition reports) need no grant. Raises ValueError when a
    sync verb carries no ``share`` arg.
    """
    if cmd in INFRASTRUCTURE_COMMANDS:
        return None
    relation = _RELATION_BY_CMD.get(cmd)
    if relation is not None:
        share = (args or {}).get("share")
        if not share:
            raise ValueError("missing share arg")
        return share_object(share), relation
    return f"{CMD_OBJECT_PREFIX}:{cmd}", RELATION_EXECUTE


def encode_cap(operation):
    """Return the base64url ``cap`` header value for a signed *operation*."""
    return base64.urlsafe_b64encode(operation.to_payload()).decode("ascii")


def decode_cap(value):
    """Unpack a base64url ``cap`` header value back into an Operation."""
    if not value:
        raise AuthorizationError("missing cap token")
    try:
        payload = base64.urlsafe_b64decode(value.encode("ascii"))
    except (binascii.Error, ValueError, UnicodeEncodeError) as exc:
        raise AuthorizationError("malformed cap token encoding") from exc
    try:
        return Operation.from_payload(payload)
    except ValueError as exc:
        raise AuthorizationError("malformed cap token payload") from exc


class ShareAuthority:
    """Issues capability grants for a share on behalf of its owner.

    The authority owns the owner's Ed25519 signing key and a namespace
    salt; both must be distributed to receivers out-of-band (receiver
    config pins the owner's public key and the namespace salt).
    """

    def __init__(self, share, owner_key, owner_hash, salt=None, clock=None):
        self.share = share
        self.object_id = share_object(share)
        self.owner_key = owner_key
        self.owner_hash = owner_hash
        self.salt = bytes(salt) if salt is not None else bytes(SALT_SIZE)
        self.hasher = NamespaceHasher(self.salt)
        self.clock = clock if clock is not None else Clock()

    def mint(self, relation, grantee_hash):
        """Mint a signed GRANT operation on this share, base64url-encoded."""
        return self.mint_grant(self.object_id, relation, grantee_hash)

    def mint_command(self, cmd, grantee_hash):
        """Mint an ``execute`` grant for a remote-execution command."""
        return self.mint_grant(f"{CMD_OBJECT_PREFIX}:{cmd}", RELATION_EXECUTE, grantee_hash)

    def mint_grant(self, object_id, relation, grantee_hash):
        """Mint a signed GRANT operation on an arbitrary object."""
        return self._issue(object_id, relation, grantee_hash, Action.GRANT)

    def revoke(self, relation, grantee_hash):
        """Mint a signed REVOKE operation, base64url-encoded."""
        return self._issue(self.object_id, relation, grantee_hash, Action.REVOKE)

    def _issue(self, object_id, relation, grantee_hash, action):
        tuple_obj = Tuple.from_plaintext(
            object_id=object_id,
            relation=relation,
            grantee=grantee_hash,
            issuer=self.owner_hash,
            hasher=self.hasher,
        )
        operation = Operation(
            tuple=tuple_obj,
            action=action,
            hlc=self.clock.now(),
        )
        signed = operation.sign(self.owner_key)
        return encode_cap(signed)


class SharePolicy:
    """Receiver-side replicated policy for shares under one namespace salt.

    ``verify_cap`` applies verified capability operations into the local
    CRDT state and then evaluates the request against it, so grants issued
    while this node was offline still authorize — and revocations with a
    newer HLC win over replayed grants (LWW-Element-Set semantics).
    """

    def __init__(self, owner_hash, salt=None, owner_public_key=None):
        self.owner_hash = owner_hash
        self.salt = bytes(salt) if salt is not None else bytes(SALT_SIZE)
        self.state = StateVector()
        self.keyring = Keyring()
        if owner_public_key is not None:
            self.keyring.register_single(owner_hash, owner_public_key)
        self.engine = Engine(
            Config(
                root_trust_anchors=frozenset({owner_hash}),
                primary_salt=self.salt,
            ),
            self.state,
        )

    def apply_policy(self, cap_value):
        """Verify and apply a policy update (e.g. a REVOKE) into local state.

        Policy updates travel over any available channel — synced Dacar
        state, a grade-0 admin envelope, or sneakernet — never as a job's
        own capability.
        """
        operation = decode_cap(cap_value)
        if not verify_operation(operation, self.keyring):
            raise AuthorizationError("policy token signature verification failed")
        self.state.apply(operation)

    def authorize(self, cmd, cap_value, sender_hash, share):
        """Authorize a share-scoped *cmd* (convenience over authorize_object)."""
        relation = required_relation(cmd)
        if relation is None:
            return
        self.authorize_object(share_object(share), relation, cap_value, sender_hash)

    def authorize_object(self, object_id, relation, cap_value, sender_hash):
        """Authorize *relation* on *object_id* for *sender_hash*.

        Raises :class:`AuthorizationError` when the cap token does not
        prove the grant.
        """
        operation = decode_cap(cap_value)
        if operation.action is not Action.GRANT:
            raise AuthorizationError("cap token is not a GRANT operation")
        if not verify_operation(operation, self.keyring):
            raise AuthorizationError("cap token signature verification failed")
        self.state.apply(operation)
        if not self.engine.evaluate(object_id, relation, sender_hash):
            raise AuthorizationError(
                f"{sender_hash.hex()} lacks {relation} on {object_id}"
            )
