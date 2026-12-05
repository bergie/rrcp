"""``lxm`` — sealed-paper payload delivery (SPEC.md §9).

The §9 grant-sync handler. The envelope payload is a sealed LXMF Paper
Message (raw packet bytes or an ``lxm://`` URI, the same dual form
factotum's ``proto=lxmf-paper role=unseal`` accepts) addressed to this
node's ``lxmf.delivery`` destination. The handler unseals the packet and
dispatches the plaintext payload by LXMF title:

* ``dacar/sync/delta`` — one Dacar §5.3 Delta; verified on ingest and
  merged into the local store (the dispatcher's :class:`SharePolicy`).
* ``dacar/sync/batch`` — a msgpack array of Delta payloads; every
  element is verified and applied individually, invalid ones dropped
  alone (Dacar SPEC §11.2.4), never all-or-nothing.

Any other title is local policy: the allowlist rejects it with
``title-denied`` unless the node registered a handler for it.

Trust boundaries (§9.2): the envelope ``cap`` token answers "may this
sender inject a paper job into my spool" (the dispatcher evaluates the
``rrcp:cmd:lxm`` execute grant before the handler runs); the signature
*inside* the seal — and beneath it the delta's own issuer signature —
answers "is this grant real". The delta's issuer signature is the sole
authority on the grant; the paper packet's Ed25519 signature never
re-signs or substitutes for it (it validates the carrier, and is
reported honestly when the sender's identity is unknown).

Outbound, :func:`seal_policy_payload` turns Dacar operation tokens into
the sealed payload for a ``cmd=lxm`` job: one token yields the
``dacar/sync/delta`` title, several yield one ``dacar/sync/batch``
message (one delta per sealed message is the Dacar convention; a batch
is pure packing, Dacar SPEC §11.2.4).
"""

import sys

import msgpack

from .. import paper
from ..auth import AuthorizationError, decode_cap
from ..dispatcher import CommandRejected
from dacar.operation import Operation

#: Titles this handler routes; anything else is rejected (§9.1 step 2).
ACCEPTED_TITLES = frozenset((paper.TITLE_DACAR_DELTA, paper.TITLE_DACAR_BATCH))


def build_lxm_handler(policy, local_identity, identity_resolver=None):
    """Return the ``cmd=lxm`` handler bound to *policy* and *local_identity*.

    *policy* is the receiver-side :class:`~rrcp.auth.SharePolicy` whose
    state the deltas merge into; *local_identity* is the daemon's RNS
    identity (the ``lxmf.delivery`` private half unseals with).
    *identity_resolver* optionally resolves the paper sender's RNS
    Identity for honest signature reporting; default tries RNS recall
    when a Reticulum instance is running.
    """

    def lxm(envelope, args, context=None):
        try:
            unsealed = paper.unseal(
                envelope.payload, local_identity, identity_resolver=identity_resolver
            )
        except paper.PaperError:
            raise CommandRejected("unseal-failed") from None
        if unsealed.title not in ACCEPTED_TITLES:
            raise CommandRejected("title-denied")
        if context is not None:
            # §5 receipt, §9.1: the unsealed contents surface on the
            # receipt regardless of dispatch outcome, so hosts whose
            # policy store lives above the dispatcher (e.g. a graph-owned
            # Dacar store) can apply the same verified operations
            context["paper"] = {
                "title": unsealed.title,
                "source": unsealed.source_hash.hex(),
                "content": bytes(unsealed.content),
            }
        if unsealed.title == paper.TITLE_DACAR_DELTA:
            _apply_delta(policy, unsealed.content)
            return
        # dacar/sync/batch: every element verified and applied
        # individually, invalid ones dropped alone (§11.2.4)
        try:
            elements = msgpack.unpackb(unsealed.content)
        except (ValueError, TypeError) as exc:
            raise CommandRejected("malformed-batch") from exc
        if not isinstance(elements, list):
            raise CommandRejected("malformed-batch")
        merged = 0
        for element in elements:
            try:
                _apply_delta(policy, element)
                merged += 1
            except AuthorizationError as exc:
                sys.stderr.write(
                    f"rrcpd: lxm batch element dropped on job {envelope.id}: {exc}\n"
                )
        if not merged:
            raise CommandRejected("batch-empty")

    return lxm


def _apply_delta(policy, content):
    """Verify-on-ingest one delta payload into *policy*'s state."""
    if isinstance(content, str):
        content = content.encode("utf-8")
    if not isinstance(content, (bytes, bytearray)):
        raise AuthorizationError("delta payload is not msgpack bytes")
    try:
        operation = Operation.from_payload(bytes(content))
    except Exception as exc:  # noqa: BLE001 — malformed deltas are dropped
        raise AuthorizationError("malformed delta payload") from exc
    policy.apply_operation(operation)


def seal_policy_payload(recipient_identity, sender_identity, tokens, timestamp=None):
    """Seal Dacar operation *tokens* into one ``cmd=lxm`` payload.

    *tokens* are base64url-or-hex Dacar §5.3 operation payloads (what
    :meth:`ShareAuthority.mint` and the ``dacar grant --no-apply -o``
    output). One token seals as ``dacar/sync/delta``; several as one
    ``dacar/sync/batch`` message. Returns the paper packet bytes ready
    as the envelope payload.
    """
    decoded = []
    for token in tokens:
        if isinstance(token, (bytes, bytearray)):
            decoded.append(bytes(token))
        else:
            decoded.append(decode_cap(token).to_payload())
    if not decoded:
        raise ValueError("at least one policy token is required")
    if len(decoded) == 1:
        title, content = paper.TITLE_DACAR_DELTA, decoded[0]
    else:
        title, content = paper.TITLE_DACAR_BATCH, msgpack.packb(decoded)
    return paper.seal(recipient_identity, sender_identity, title, content, timestamp=timestamp)
