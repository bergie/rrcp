"""Envelope wire format for ``.rrcp`` bundle files — SPEC.md §3.

An envelope is an ASCII ndb-style header block, a blank line (``\\n\\n``),
and an optional binary payload body. Reticulum Link and Resource transport
provide encryption and integrity over active links, so the header stays
inspectable at rest while the ``cap`` field carries the cryptographic
provenance token.
"""

import hashlib
import re

from .grades import is_valid_grade

#: Wire protocol version (SPEC.md §3.1 ``v``).
PROTOCOL_VERSION = 1

#: Header fields in canonical serialization order (SPEC.md §3.1).
FIELD_ORDER = (
    "v",
    "id",
    "grade",
    "src",
    "dst",
    "via",
    "created",
    "ttl",
    "flags",
    "cmd",
    "args",
    "sha256",
    "cap",
)

#: Fields every envelope must carry. ``sha256`` is required only when the
#: payload is non-empty (SPEC.md §3.1).
REQUIRED_FIELDS = ("v", "id", "grade", "src", "dst", "created", "ttl", "cmd", "cap")

#: DTN flags (SPEC.md §3.1 ``flags``).
KNOWN_FLAGS = frozenset(("custody", "report-deliv", "report-del"))

_ID_RE = re.compile(r"^[0-9a-f]{8}$")
_HASH32_RE = re.compile(r"^[0-9a-f]{32}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_UINT_RE = re.compile(r"^[0-9]+$")
_ASCII_RE = re.compile(r"^[\x20-\x7e]*$")
#: Command names are lowercase hyphenated tokens (``sync-delta``,
#: ``rss-fetch``, ``rrcp-ccs``). Restricting the charset keeps handler
#: allowlists unambiguous and audit-log fields space-free.
_CMD_RE = re.compile(r"^[0-9a-z][0-9a-z-]*$")


class EnvelopeError(ValueError):
    """An ``.rrcp`` envelope is malformed or fails validation."""


#: Upper bound on ingestible envelope size (header + payload). This is a
#: hostile-input guard, not the bearer's ``max_bytes`` policy (§4.1): a
#: peer pushing a multi-gigabyte envelope must not be able to exhaust
#: memory or disk on a receiver. Generous enough for any legitimate
#: bundled sync-delta.
MAX_ENVELOPE_BYTES = 16 * 1024 * 1024


class Envelope:
    """A parsed or to-be-serialized RRCP job envelope.

    ``fields`` holds the known header fields, ``extras`` any unknown
    ``key=value`` pairs (preserved verbatim for forward compatibility),
    and ``payload`` the binary body after the blank separator line.
    """

    def __init__(self, fields, payload=b"", extras=None):
        self.fields = dict(fields)
        self.extras = dict(extras or {})
        self.payload = bytes(payload)

    @property
    def id(self):
        return self.fields["id"]

    @property
    def grade(self):
        return self.fields["grade"]

    @property
    def cmd(self):
        return self.fields["cmd"]

    @property
    def created(self):
        return int(self.fields["created"])

    @property
    def ttl(self):
        return int(self.fields["ttl"])

    @property
    def flags(self):
        raw = self.fields.get("flags", "")
        return tuple(flag for flag in raw.split(",") if flag)

    def has_flag(self, flag):
        return flag in self.flags

    def expired(self, now):
        """Return True once *now* is past ``created + ttl`` (SPEC.md §3.1)."""
        return now > self.created + self.ttl

    @property
    def filename(self):
        """Spool filename per the §2.1 convention."""
        return f"{self.grade}-{self.created:08x}-{self.id}.rrcp"

    def sha256(self):
        """Return the payload digest, empty for a 0-byte payload."""
        if not self.payload:
            return ""
        return hashlib.sha256(self.payload).hexdigest()

    def serialize(self):
        """Return the full wire representation (header, blank line, payload)."""
        fields = dict(self.fields)
        fields.update(self.extras)
        fields["sha256"] = self.sha256()

        lines = []
        emitted = set()
        for key in FIELD_ORDER:
            value = fields.get(key)
            if key == "sha256" and not value:
                continue
            if value is None:
                continue
            _validate_header_value(key, value)
            lines.append(f"{key}={value}")
            emitted.add(key)
        for key, value in fields.items():
            if key in emitted or key == "sha256":
                continue
            _validate_header_value(key, value)
            lines.append(f"{key}={value}")

        header = "\n".join(lines)
        try:
            encoded_header = header.encode("ascii")
        except UnicodeEncodeError as exc:
            raise EnvelopeError("header values must be ASCII") from exc
        return encoded_header + b"\n\n" + self.payload


def _validate_header_value(key, value):
    if not isinstance(value, str):
        raise EnvelopeError(f"header field {key} must be a string")
    if not _ASCII_RE.match(value):
        raise EnvelopeError(f"header field {key} must be printable ASCII")


def parse(data):
    """Parse an ``.rrcp`` envelope, verifying payload integrity.

    Raises :class:`EnvelopeError` on malformed headers, missing required
    fields, or a ``sha256`` digest that does not match the payload.
    """
    if isinstance(data, str):
        raise EnvelopeError("envelope data must be bytes")
    data = bytes(data)

    sep = data.find(b"\n\n")
    if sep == -1:
        header_blob, payload = data, b""
    else:
        header_blob, payload = data[:sep], data[sep + 2 :]

    fields = {}
    extras = {}
    for raw_line in header_blob.split(b"\n"):
        if not raw_line:
            continue
        try:
            line = raw_line.decode("ascii")
        except UnicodeDecodeError as exc:
            raise EnvelopeError("header must be ASCII") from exc
        key, eq, value = line.partition("=")
        if not eq or not key:
            raise EnvelopeError(f"malformed header line: {line!r}")
        if key in FIELD_ORDER:
            fields[key] = value
        else:
            extras[key] = value

    for key in REQUIRED_FIELDS:
        if not fields.get(key):
            raise EnvelopeError(f"missing required field: {key}")

    if fields["v"] != str(PROTOCOL_VERSION):
        raise EnvelopeError(f"unsupported protocol version: {fields['v']!r}")
    if not is_valid_grade(fields["grade"]):
        raise EnvelopeError(f"invalid grade: {fields['grade']!r}")
    if not _CMD_RE.match(fields["cmd"]):
        raise EnvelopeError(f"malformed cmd: {fields['cmd']!r}")
    if not _ID_RE.match(fields["id"]):
        raise EnvelopeError(f"malformed id: {fields['id']!r}")
    for key in ("src", "dst"):
        if not _HASH32_RE.match(fields[key]):
            raise EnvelopeError(f"malformed {key}: {fields[key]!r}")
    for key in ("created", "ttl"):
        if not _UINT_RE.match(fields[key]):
            raise EnvelopeError(f"malformed {key}: {fields[key]!r}")
    if int(fields["created"]) > 0xFFFFFFFF:
        # §2.1 spool filenames carry the timestamp as 8 hex chars
        raise EnvelopeError(f"created exceeds the 8-hex-char range: {fields['created']!r}")
    for flag in (flag for flag in fields.get("flags", "").split(",") if flag):
        if flag not in KNOWN_FLAGS:
            raise EnvelopeError(f"unknown flag: {flag!r}")

    envelope = Envelope(fields, payload, extras)
    claimed = fields.get("sha256", "")
    actual = envelope.sha256()
    if payload:
        if not claimed:
            raise EnvelopeError("missing sha256 for non-empty payload")
        if not _SHA256_RE.match(claimed):
            raise EnvelopeError(f"malformed sha256: {claimed!r}")
        if claimed != actual:
            raise EnvelopeError("sha256 does not match payload")
    elif claimed:
        raise EnvelopeError("sha256 present but payload is empty")
    return envelope
