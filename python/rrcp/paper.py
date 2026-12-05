"""Sealed LXMF Paper Message seal/unseal — SPEC.md §9 (``cmd=lxm``).

The ``cmd=lxm`` handler's payloads are upstream LXMF paper packets: a
16-byte ``lxmf.delivery`` destination hash followed by the destination's
RNS identity encryption (ephemeral X25519 ECDH, HKDF-SHA256 key
derivation, Fernet AES-128-CBC + HMAC authenticated encryption) of the
clear form ``source_hash(16) ‖ signature(64) ‖ msgpack[timestamp, title,
content, fields]`` — the exact bytes factotum's ``proto=lxmf-paper``
seal/unseal produce (factotum-like.md §4.3).

This module implements the format directly over RNS primitives so the
canonical dispatcher needs no dependency beyond ``rns``/``dacar``: the
suite lives in RNS identity cryptography, the container is plain
msgpack, and the wire format is pinned by the interop tests against the
upstream ``LXMF`` library.
"""

import base64
import binascii

import msgpack

#: The ``lxmf.delivery`` destination every paper packet addresses.
DELIVERY_APP_NAME = "lxmf"
DELIVERY_ASPECT = "delivery"
DELIVERY_FULL_NAME = f"{DELIVERY_APP_NAME}.{DELIVERY_ASPECT}"

#: Destination hash length (RNS Identity TRUNCATED_HASH_LEN // 8).
DESTINATION_LENGTH = 16
SIGNATURE_LENGTH = 64
EPHEMERAL_KEY_LENGTH = 32

#: Paper packets always carry the destination hash in the clear, followed
#: by an encrypted blob that starts with the ephemeral X25519 public key.
MIN_PACKET_LENGTH = DESTINATION_LENGTH + EPHEMERAL_KEY_LENGTH + 1

#: ``lxm://`` URI scheme for paper messages (upstream LXMF).
URI_PREFIX = "lxm://"

#: LXMF titles the §9 title dispatch routes; anything else is local policy.
TITLE_DACAR_DELTA = "dacar/sync/delta"
TITLE_DACAR_BATCH = "dacar/sync/batch"


class PaperError(ValueError):
    """A paper payload is malformed, undecryptable, or not paper at all."""


class UnsealedPaper:
    """One unsealed paper message: its LXMF fields and signature status.

    ``signature_valid`` is ``True`` when the packet's Ed25519 signature
    verifies against the sender's known public key, ``False`` when the
    sender's key is known and the signature is wrong, and ``None`` when
    the sender's identity is unknown (reported honestly, per
    factotum-like.md §4.3 — authenticity is a separate fact and never
    gates decryption; the enclosed Dacar delta's own signature is the
    sole authority on any grant it carries, SPEC.md §9.2).
    """

    def __init__(self, dest_hash, source_hash, signature, timestamp, title, content, fields):
        self.dest_hash = dest_hash
        self.source_hash = source_hash
        self.signature = signature
        self.timestamp = timestamp
        self.title = title
        self.content = content
        self.fields = fields if fields is not None else {}
        self.signature_valid = None


def delivery_destination_hash(identity):
    """Return the 16-byte ``lxmf.delivery`` destination hash for *identity*."""
    import RNS

    return RNS.Destination.hash_from_name_and_identity(DELIVERY_FULL_NAME, identity)


def _pack_payload(timestamp, title, content, fields):
    """Pack the LXMF payload exactly like the upstream library."""
    return msgpack.packb([timestamp, title, content, fields])


def pack_lxmf(recipient_identity, sender_identity, title, content, fields=None, timestamp=None):
    """Build the clear LXMF packet for *recipient_identity*.

    Returns ``dest_hash(16) ‖ source_hash(16) ‖ signature(64) ‖ payload``.
    """
    import RNS

    if timestamp is None:
        raise PaperError("a paper seal needs an explicit timestamp")
    dest_hash = delivery_destination_hash(recipient_identity)
    source_hash = sender_identity.hash
    if isinstance(title, str):
        title = title.encode("utf-8")
    payload = [timestamp, title, content, fields if fields is not None else {}]
    packed_payload = _pack_payload(timestamp, title, content, fields)
    hashed_part = dest_hash + source_hash + packed_payload
    message_hash = RNS.Identity.full_hash(hashed_part)
    signature = sender_identity.sign(hashed_part + message_hash)
    return dest_hash + source_hash + signature + packed_payload


def seal(recipient_identity, sender_identity, title, content, fields=None, timestamp=None):
    """Seal *title*/*content* into a paper packet for *recipient_identity*.

    Returns the paper packet bytes: ``dest_hash(16) ‖ encrypt(rest)``,
    the same wire form the upstream ``LXMF`` library's PAPER delivery
    produces. Sealing must be deterministic-input-deterministic-output
    except for the ephemeral key, so tests pin the container structure.
    """
    import RNS

    packed = pack_lxmf(recipient_identity, sender_identity, title, content, fields, timestamp)
    # identity-level encryption (ephemeral X25519 for the recipient's
    # key); skipping Destination.encrypt avoids the ratchet-table lookup
    # so sealing works without a running Reticulum instance
    encrypted = recipient_identity.encrypt(packed[DESTINATION_LENGTH:])
    return packed[:DESTINATION_LENGTH] + encrypted


def seal_uri(recipient_identity, sender_identity, title, content, fields=None, timestamp=None):
    """Return the ``lxm://`` URI of :func:`seal` (padding stripped)."""
    encoded = base64.urlsafe_b64encode(
        seal(recipient_identity, sender_identity, title, content, fields, timestamp)
    )
    return URI_PREFIX + encoded.decode("ascii").rstrip("=")


def parse_payload(payload):
    """Normalize an envelope payload into paper packet bytes.

    Accepts the raw packet bytes or an ``lxm://`` URI (whitespace
    trimmed, padding tolerated) — the same dual form factotum's unseal
    accepts. Raises :class:`PaperError` otherwise.
    """
    if isinstance(payload, str):
        payload = payload.strip().encode("utf-8")
    text = payload.strip()
    if text[: len(URI_PREFIX)].lower() == URI_PREFIX.encode("ascii"):
        encoded = text[len(URI_PREFIX) :].replace(b"/", b"")
        try:
            return base64.urlsafe_b64decode(encoded + b"=" * (-len(encoded) % 4))
        except (binascii.Error, ValueError) as exc:
            raise PaperError("malformed lxm:// URI payload") from exc
    if len(payload) < MIN_PACKET_LENGTH:
        raise PaperError(f"paper payload too short: {len(payload)} bytes")
    return bytes(payload)


def _resolve_identity(source_hash, resolver):
    """Resolve the sender's RNS Identity, or None when unknown."""
    if resolver is not None:
        try:
            return resolver(source_hash)
        except Exception:  # noqa: BLE001 — resolver failures mean unknown
            return None
    try:
        import RNS

        return RNS.Identity.recall(source_hash, _no_use=True)
    except Exception:  # noqa: BLE001 — no Reticulum instance: unknown
        return None


def unseal(payload, local_identity, identity_resolver=None):
    """Unseal a paper packet with the local node's RNS identity.

    Returns an :class:`UnsealedPaper`. Raises :class:`PaperError` when
    the payload is malformed or does not decrypt under
    *local_identity*'s ``lxmf.delivery`` destination.
    """
    import RNS

    packet = parse_payload(payload)
    dest_hash = packet[:DESTINATION_LENGTH]
    try:
        plaintext = local_identity.decrypt(packet[DESTINATION_LENGTH:])
    except Exception as exc:  # noqa: BLE001 — any crypto failure is unseal-failed
        raise PaperError("paper packet does not decrypt under this node") from exc
    if plaintext is None:
        raise PaperError("paper packet does not decrypt under this node")
    source_hash = plaintext[:DESTINATION_LENGTH]
    signature = plaintext[DESTINATION_LENGTH : DESTINATION_LENGTH + SIGNATURE_LENGTH]
    packed_payload = plaintext[DESTINATION_LENGTH + SIGNATURE_LENGTH :]
    try:
        unpacked = msgpack.unpackb(packed_payload)
    except (binascii.Error, ValueError) as exc:
        raise PaperError("paper payload is not a msgpack LXMF payload") from exc
    if not isinstance(unpacked, list) or len(unpacked) < 4:
        raise PaperError("paper payload is not a LXMF message")
    # stamp stripping matches upstream: the stamp rides element [4] and
    # the signed container is the stamp-free four-element payload
    if len(unpacked) > 4:
        unpacked = unpacked[:4]
        packed_payload = msgpack.packb(unpacked)
    timestamp, title, content, fields = unpacked[:4]
    hashed_part = dest_hash + source_hash + packed_payload
    message_hash = RNS.Identity.full_hash(hashed_part)
    signed_part = hashed_part + message_hash
    result = UnsealedPaper(dest_hash, source_hash, signature, timestamp, title, content, fields)
    if isinstance(title, bytes):
        result.title = title.decode("utf-8", "replace")
    if isinstance(content, str):
        result.content = content.encode("utf-8")
    source = _resolve_identity(source_hash, identity_resolver)
    if source is not None:
        try:
            result.signature_valid = source.validate(signature, signed_part)
        except Exception:  # noqa: BLE001 — a broken key is not a valid one
            result.signature_valid = False
    return result
