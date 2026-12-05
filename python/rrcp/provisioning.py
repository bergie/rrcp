"""Out-of-band provisioning pair — SPEC.md §9.4.

A receiver with no policy state fails closed: every ``cap`` verification
and every Delta ingest is rejected until the store holds at least one
trust anchor. The initial anchor set — and the spool's namespace salt
where the deployment uses one — is therefore a local provisioning act:
written to the spool's ``state/`` by a provisioning tool, or carried on
the sneakernet mount itself, never received as unsealed network traffic.

The pair lives in the spool's state directory:

* ``<spoolRoot>/state/anchors`` — trusted owner identity hashes, one
  32-hex value per line; empty lines are skipped. An **absent** file
  anchors the local identity alone (a fresh node is its own trust
  anchor, matching the dacar CLI's fresh-store convention); an **empty**
  file anchors nobody and the policy fails closed.
* ``<spoolDir>/state/cap-salt`` — the 32-byte namespace salt as 64 hex
  characters.

Resolution order everywhere: the state files are the spool's durable
provisioned state and win over CLI arguments; the CLI arguments
(``--owner-public-key``, ``--salt``) are the fallback for nodes
provisioned purely from the command line.
"""

import os
import re

from .auth import SharePolicy, SALT_SIZE

ANCHORS_FILE = "anchors"
SALT_FILE = "cap-salt"

_HASH_LINE_RE = re.compile(r"^[0-9a-f]{32}$")
_SALT_RE = re.compile(r"^[0-9a-f]{64}$")


class ProvisioningError(ValueError):
    """The provisioning pair is malformed (§9.4 is a local provisioning
    act; a malformed file is an operator error, never network input)."""


def anchors_path(spool_root):
    return os.path.join(spool_root, "state", ANCHORS_FILE)


def salt_path(spool_root):
    return os.path.join(spool_root, "state", SALT_FILE)


def load_anchors(spool_root):
    """Return the provisioned anchor hashes as a list of 16-byte values.

    ``None`` when the anchors file is absent (the caller falls back to
    the local identity). An empty file yields ``[]`` — the fail-closed
    state. Malformed lines raise :class:`ProvisioningError`.
    """
    path = anchors_path(spool_root)
    if not os.path.exists(path):
        return None
    anchors = []
    with open(path) as handle:
        for line in handle.read().split("\n"):
            token = line.strip()
            if not token:
                continue
            if not _HASH_LINE_RE.match(token):
                raise ProvisioningError(
                    f"malformed anchor line in {path}: {token!r}"
                )
            anchors.append(bytes.fromhex(token))
    return anchors


def load_salt(spool_root):
    """Return the provisioned namespace salt, or ``None`` when the
    ``cap-salt`` file is absent (the caller falls back to its argument).
    Malformed content raises :class:`ProvisioningError`."""
    path = salt_path(spool_root)
    if not os.path.exists(path):
        return None
    with open(path) as handle:
        token = handle.read().strip()
    if not _SALT_RE.match(token):
        raise ProvisioningError(f"malformed salt in {path}")
    return bytes.fromhex(token)


def write_anchors(spool_root, hashes):
    """Provision the anchors file (one 32-hex hash per line). Empty
    *hashes* writes the fail-closed empty file."""
    directory = os.path.dirname(anchors_path(spool_root))
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(anchors_path(spool_root), "w") as handle:
        for value in hashes:
            if isinstance(value, (bytes, bytearray)):
                handle.write(bytes(value).hex() + "\n")
            else:
                handle.write(str(value).strip() + "\n")


def write_salt(spool_root, salt):
    """Provision the cap-salt file (64 hex characters)."""
    salt = bytes(salt)
    if len(salt) != SALT_SIZE:
        raise ProvisioningError(
            f"a namespace salt is {SALT_SIZE} bytes, got {len(salt)}"
        )
    directory = os.path.dirname(salt_path(spool_root))
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(salt_path(spool_root), "w") as handle:
        handle.write(salt.hex() + "\n")


def policy_from_spool(
    spool_root,
    owner_hash=None,
    salt=None,
    owner_public_key=None,
    identity_hash=None,
):
    """Build the receiver-side :class:`SharePolicy` from the provisioning
    pair, falling back to the node's own identity when the anchors file
    is absent (§9.4).

    *owner_hash* / *salt* are the CLI-provided fallbacks; *identity_hash*
    is the local node's own 16-byte identity hash (the anchor when no
    anchors file exists). Keys for the anchored issuers arrive through
    *owner_public_key* (a single 32-byte Ed25519 key, a sequence parallel
    to the anchors, or a ``{hash: key}`` mapping); anchors without a
    locally known key deny everything until the issuer is recalled from
    RNS or provisioned.
    """
    file_anchors = load_anchors(spool_root)
    file_salt = load_salt(spool_root)
    if file_salt is not None:
        salt = file_salt
    if file_anchors is None:
        anchors = [owner_hash] if owner_hash is not None else (
            [identity_hash] if identity_hash is not None else []
        )
    else:
        anchors = file_anchors
    if isinstance(owner_public_key, dict) and len(anchors) != 1:
        keys = owner_public_key
    elif owner_public_key is not None and len(anchors) > 1:
        if isinstance(owner_public_key, (bytes, bytearray)):
            raise ProvisioningError(
                "a single public key anchors exactly one identity"
            )
        keys = owner_public_key
    else:
        keys = owner_public_key
    return SharePolicy(anchors, salt=salt, owner_public_key=keys)
