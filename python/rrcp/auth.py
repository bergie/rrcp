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
import hashlib

from .content import kind_collection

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


def owner_hash_from_public_key(public_key):
    """Dacar issuer hash for an RNS identity's public key.

    SHA-256 over the full 64-byte RNS public key (X25519 ‖ Ed25519),
    truncated to 16 bytes — exactly ``RNS.Identity.hash`` and the issuer
    convention the dacar CLI uses, so grant operations minted by either
    side verify on the other.
    """
    public_key = bytes(public_key)
    if len(public_key) != 64:
        raise ValueError(
            "an RNS identity public key is 64 bytes (X25519 ‖ Ed25519),"
            f" got {len(public_key)}"
        )
    return hashlib.sha256(public_key).digest()[:16]


def load_owner(path):
    """Load the share-owner RNS identity from an RNS identity file.

    The owner is a full RNS identity (the format ``dacar identity new``
    and ``rrcp-provision owner`` produce): its identity hash is the Dacar
    trust anchor / issuer hash, its Ed25519 half signs grant operations.
    Returns ``(identity, owner_hash)``.
    """
    import RNS

    identity = RNS.Identity.from_file(path)
    if identity is None or identity.sig_prv is None:
        raise ValueError(f"not a loadable RNS identity with a signing key: {path}")
    return identity, identity.hash


def share_object(share):
    """Return the Dacar object label for *share* (e.g. ``rrcp:sync:notes``)."""
    return f"{SYNC_OBJECT_PREFIX}:{share}"


def required_relation(cmd):
    """Return the share relation *cmd* requires, or None if not share-scoped."""
    return _RELATION_BY_CMD.get(cmd)


def content_collection(args):
    """The content collection a content-* command's arguments name.

    An explicit ``collection=`` arg wins, then the slot naming
    convention, then a content-fetch ``kind`` mapping, else ``feeds``:

    * ``collection=`` arg, when present
    * ``feed-*`` slots -> ``feeds``
    * ``weather`` and ``tides-*`` slots -> ``weather``
    * ``content-fetch`` jobs -> the kind's collection
      (``kind=article``/``image`` -> ``feeds``, ``kind=book`` -> ``books``)
    * anything else -> ``feeds``
    """
    args = args or {}
    if args.get("collection"):
        return args["collection"]
    slot = args.get("slot", "")
    if slot.startswith("feed-"):
        return "feeds"
    if slot == "weather" or slot.startswith("tides-"):
        return "weather"
    return kind_collection(args.get("kind")) or "feeds"


def authorization_target(cmd, args):
    """Return ``(object_id, relation)`` *cmd* must be authorized for.

    Sync verbs authorize against ``rrcp:sync:<share>`` with the relation
    the verb needs; content-sync authorizes the sender's ``write`` on
    ``rrcp:content:<collection>`` (profiles/content-sync.md §6: only the
    gateway holds write) and content-pull the recipient's ``read``;
    every other user command authorizes against ``rrcp:cmd:<cmd>`` with
    ``execute``; infrastructure records (custody signals, disposition
    reports) need no grant. Raises ValueError when a sync verb carries
    no ``share`` arg.
    """
    if cmd in INFRASTRUCTURE_COMMANDS:
        return None
    if cmd == "content-sync":
        return f"rrcp:content:{content_collection(args)}", RELATION_WRITE
    if cmd == "content-pull":
        return f"rrcp:content:{content_collection(args)}", RELATION_READ
    if cmd == "content-fetch":
        return f"rrcp:content:{content_collection(args)}", RELATION_EXECUTE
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
    """Unpack a ``cap`` header value back into an Operation.

    SPEC.md §3.1 allows ``base64url-or-hex`` tokens; hex is what the
    dacar CLI's ``grant --no-apply -o`` emits, so its grants can ride
    RRCP jobs unmodified. Whitespace around the token is tolerated.
    """
    if not value:
        raise AuthorizationError("missing cap token")
    value = value.strip()
    try:
        payload = base64.urlsafe_b64decode(value.encode("ascii"))
        return Operation.from_payload(payload)
    except (binascii.Error, ValueError, UnicodeEncodeError):
        pass  # fall through to the hex form
    try:
        payload = bytes.fromhex(value)
        return Operation.from_payload(payload)
    except ValueError as exc:
        raise AuthorizationError("malformed cap token payload") from exc


class ShareAuthority:
    """Issues capability grants for a share on behalf of its owner.

    The authority holds the owner's RNS identity: its identity hash is
    the Dacar trust anchor / issuer hash and its Ed25519 half signs the
    grant operations. The identity is the same file format the dacar CLI
    manages, so owner key material moves between the tools unchanged.
    Receivers pin the owner's identity hash and Ed25519 public key plus
    the namespace salt out-of-band.
    """

    def __init__(self, share, owner_identity, salt=None, clock=None):
        self.share = share
        self.object_id = share_object(share)
        self.owner_identity = owner_identity
        self.owner_key = owner_identity.sig_prv
        self.owner_hash = owner_hash_from_public_key(owner_identity.get_public_key())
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


class ProvisionedCaps:
    """Pre-minted capability tokens for a node that does not hold the
    owner key — the finer-grained distribution model.

    Tokens are signed GRANT operations minted out-of-band, e.g. by the
    dacar CLI (``dacar grant <peer> write rrcp:sync:notes --no-apply``)
    or an owner's :class:`ShareAuthority`, and labeled by the relation
    they grant. On load, share-relation tokens are verified against the
    pinned owner key and checked to actually grant this node's identity
    on the share, so a mistyped or stale token fails fast at startup
    instead of producing jobs that every receiver rejects. Execute
    tokens are signature-verified only — the receiving side enforces the
    command object.
    """

    def __init__(self, owner_hash, salt, owner_public_key, identity_hash, share=None, caps=None):
        self.owner_hash = owner_hash
        self._tokens = dict(caps or {})
        if share is not None:
            policy = SharePolicy(owner_hash, salt=salt, owner_public_key=owner_public_key)
            for relation in (RELATION_READ, RELATION_WRITE):
                token = self._tokens.get(relation)
                if token is None:
                    continue
                try:
                    policy.authorize_object(share_object(share), relation, token, identity_hash)
                except AuthorizationError as exc:
                    raise ValueError(
                        f"provisioned {relation} cap does not grant this node on {share}: {exc}"
                    ) from exc

    def mint(self, relation, grantee_hash):
        """Return the provisioned token for *relation* (interface twin of
        :meth:`ShareAuthority.mint`)."""
        return self._grant(relation)

    def mint_grant(self, object_id, relation, grantee_hash):
        """Return the provisioned token for *relation* (interface twin of
        :meth:`ShareAuthority.mint_grant`)."""
        return self._grant(relation)

    def mint_command(self, cmd, grantee_hash):
        """Return the provisioned ``execute`` token (interface twin of
        :meth:`ShareAuthority.mint_command`)."""
        return self._grant(RELATION_EXECUTE)

    def _grant(self, relation):
        try:
            return self._tokens[relation]
        except KeyError:
            raise KeyError(f"no provisioned {relation} cap for this node") from None


def parse_caps(values):
    """Parse ``--cap`` provisions into unlabeled and share-labeled maps.

    ``write=TOKEN`` labels only the relation; ``notes/write=TOKEN`` also
    names the share it grants (share names are slugs, so the ``/``
    disambiguates). Unlabeled provisions are only valid when exactly one
    share is mounted. Recognized relations are the share relations
    (``read``, ``write``) and ``execute`` for remote-execution commands.

    Returns ``(unlabeled, labeled)``: *unlabeled* maps relation→token,
    *labeled* maps share→{relation: token}.
    """
    unlabeled, labeled = {}, {}
    for value in values or ():
        label, sep, token = value.partition("=")
        if not sep or not label or not token:
            raise ValueError(f"malformed cap provision: {value!r}")
        share = None
        relation = label
        if "/" in label:
            share, _, relation = label.partition("/")
            if not share:
                raise ValueError(f"malformed cap provision: {value!r}")
        if relation not in (RELATION_READ, RELATION_WRITE, RELATION_EXECUTE):
            raise ValueError(f"unknown relation in cap provision: {relation!r}")
        if any(ch.isspace() for ch in token):
            # cap tokens (base64url or hex) never contain whitespace; a
            # spaced value means tokens were pasted together
            raise ValueError(f"cap token for {label!r} contains whitespace")
        target = unlabeled if share is None else labeled.setdefault(share, {})
        if relation in target:
            raise ValueError(f"duplicate cap provision for {label!r}")
        target[relation] = token
    return unlabeled, labeled


class SharePolicy:
    """Receiver-side replicated policy for shares under one namespace salt.

    ``verify_cap`` applies verified capability operations into the local
    CRDT state and then evaluates the request against it, so grants issued
    while this node was offline still authorize — and revocations with a
    newer HLC win over replayed grants (LWW-Element-Set semantics).
    """

    def __init__(self, owner_hash, salt=None, owner_public_key=None):
        """*owner_hash* is one 16-byte anchor or a sequence of them; when a
        sequence, *owner_public_key* is either a parallel sequence of
        32-byte Ed25519 keys or a mapping ``{anchor_hash: key}``. An empty
        anchor set builds a fail-closed policy: every authorize fails
        until the receiver is provisioned (§9.4)."""
        if isinstance(owner_hash, (bytes, bytearray)):
            anchors = [bytes(owner_hash)]
        else:
            anchors = [bytes(anchor) for anchor in (owner_hash or [])]
        self.anchors = tuple(anchors)
        self.owner_hash = anchors[0] if anchors else None
        self.salt = bytes(salt) if salt is not None else bytes(SALT_SIZE)
        self.state = StateVector()
        self.keyring = Keyring()
        if owner_public_key is not None:
            if isinstance(owner_public_key, dict):
                for anchor, key in owner_public_key.items():
                    self.keyring.register_single(bytes(anchor), bytes(key))
            elif isinstance(owner_public_key, (bytes, bytearray)):
                if len(anchors) != 1:
                    raise ValueError(
                        "a single public key anchors exactly one identity"
                    )
                self.keyring.register_single(anchors[0], bytes(owner_public_key))
            else:
                if len(owner_public_key) != len(anchors):
                    raise ValueError(
                        "one public key per anchored identity is required"
                    )
                for anchor, key in zip(anchors, owner_public_key):
                    self.keyring.register_single(anchor, bytes(key))
        self.engine = None
        if self.anchors:
            self.engine = Engine(
                Config(
                    root_trust_anchors=frozenset(self.anchors),
                    primary_salt=self.salt,
                ),
                self.state,
            )

    def apply_operation(self, operation):
        """Verify-on-ingest and apply one Dacar §5.3 operation into state.

        The ingest path for policy deltas carried by the §9 ``cmd=lxm``
        handler (and any other channel that delivers raw operation
        payloads): the signature must verify against the keyring before
        the CRDT state may mutate. Raises :class:`AuthorizationError` —
        callers drop the delta, never silently accept it.
        """
        if self.engine is None:
            # §9.4: a receiver with no trust anchors fails closed —
            # every Delta ingest is rejected until provisioned
            raise AuthorizationError("no trust anchors — fail closed")
        if not verify_operation(operation, self.keyring):
            raise AuthorizationError("policy operation signature verification failed")
        self.state.apply(operation)

    def apply_policy(self, cap_value):
        """Verify and apply a policy update (e.g. a REVOKE) into local state.

        Policy updates travel over any available channel — synced Dacar
        state, a grade-0 admin envelope, or sneakernet — never as a job's
        own capability.
        """
        self.apply_operation(decode_cap(cap_value))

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
        if self.engine is None:
            # §9.4: a receiver with no trust anchors fails closed
            raise AuthorizationError("no trust anchors — fail closed")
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
