"""sync-delta packed file batch codec — SPEC.md §6.2 verb 3.

A ``sync-delta`` payload carries updated files and deletion tombstones in
a single ``rnews``-inspired binary/text stream so dozens of small Markdown
notes transfer in one Reticulum Resource:

    #! rncp-file 1420 path=gear/anchor-watch.md sha256=... mtime=... ver=...
    <1420 raw bytes of gear/anchor-watch.md>
    #! rncp-del path=old-draft.md mtime=... ver=...

Every ``#! rncp-file <byte-length>`` header declares the exact payload
byte length, so the receiver extracts files in a single streaming pass
with zero escaping or Base64 overhead, verifying each file's ``sha256``
before handing it to the caller (SPEC.md §8 bounds: a line buffer plus a
per-file buffer, nothing more).

Header lines are UTF-8; token values containing spaces or quotes are
double-quoted with backslash escapes (see :mod:`rrcp.sync.fields`), so
real-world note names (``My Notes/2026-11-28 Log.md``, unicode titles)
round-trip exactly.
"""

import hashlib
import io
import re

from .fields import format_fields, tokenize
from .index import format_ver, parse_ver

FILE_DIRECTIVE = "rncp-file"
DEL_DIRECTIVE = "rncp-del"

EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()

_UINT_RE = re.compile(r"^[0-9]+$")


class DeltaError(ValueError):
    """A sync-delta stream is malformed or fails payload verification."""


def validate_rel_path(path):
    """Enforce the §8 path traversal guard for share-relative paths.

    Spaces and non-ASCII characters are legal (quoted/UTF-8 on the wire);
    absolute paths, traversal segments, empty segments, line-framing
    characters, and backslashes are not. Backslashes are rejected because
    Windows filesystems treat them as separators, so ``a\\..\\..\\b``
    would escape the share root there despite passing the ``/`` checks.
    """
    if (
        not path
        or path.startswith("/")
        or any(part in ("", ".", "..") for part in path.split("/"))
    ):
        raise DeltaError(f"unsafe share path: {path!r}")
    if any(ch in path for ch in ("\\", "\n", "\r", "\x00")):
        raise DeltaError(f"share paths must not contain framing characters: {path!r}")


def _parse_kv(tokens, line):
    """Parse ``key=value`` tokens into a dict, rejecting duplicates."""
    fields = {}
    try:
        pairs = tokenize(" ".join(tokens))
    except ValueError as exc:
        raise DeltaError(str(exc)) from exc
    for key, value in pairs:
        if key in fields:
            raise DeltaError(f"malformed delta header field: duplicate {key!r}")
        fields[key] = value
    return fields


def _parse_header(text):
    """Split a delta header line into ``(directive, rest_tokens)``."""
    tokens = text.split(" ")
    if len(tokens) < 2 or tokens[0] != "#!":
        raise DeltaError(f"malformed delta header: {text!r}")
    return tokens[1], tokens[2:]


class DeltaWriter:
    """Builds a sync-delta stream with exact byte framing."""

    def __init__(self):
        self._buf = bytearray()

    def add_file(self, path, data, *, mtime, ver, sha256=None):
        """Append one ``#! rncp-file`` record; *data* is raw bytes."""
        validate_rel_path(path)
        data = bytes(data)
        digest = sha256 or hashlib.sha256(data).hexdigest()
        header = (
            format_fields(
                (
                    ("path", path),
                    ("sha256", digest),
                    ("mtime", int(mtime)),
                    ("ver", format_ver(ver)),
                )
            )
        )
        self._buf += f"#! {FILE_DIRECTIVE} {len(data)} {header}\n".encode("utf-8") + data

    def add_deletion(self, path, *, mtime, ver):
        """Append one ``#! rncp-del`` tombstone record."""
        validate_rel_path(path)
        header = format_fields(
            (
                ("path", path),
                ("mtime", int(mtime)),
                ("ver", format_ver(ver)),
            )
        )
        self._buf += f"#! {DEL_DIRECTIVE} {header}\n".encode("utf-8")

    def getvalue(self):
        return bytes(self._buf)


class DeltaReader:
    """Single-pass streaming reader over a sync-delta stream.

    Works on any binary file-like object; memory use is one header line
    plus one file payload at a time, per the §8 embedded bounds.
    """

    def __init__(self, stream):
        self._stream = stream

    def events(self):
        """Yield ``file`` and ``deletion`` events, verifying each payload."""
        while True:
            line = self._stream.readline()
            if not line:
                return
            if not line.endswith(b"\n"):
                raise DeltaError(f"unterminated delta header: {line!r}")
            text = line[:-1].decode("utf-8")
            if not text:
                continue
            directive, rest = _parse_header(text)
            if directive == FILE_DIRECTIVE:
                if not rest or not rest[0].isdigit():
                    raise DeltaError(f"missing byte length in delta header: {text!r}")
                yield self._read_file(int(rest[0]), _parse_kv(rest[1:], text))
            elif directive == DEL_DIRECTIVE:
                yield self._deletion(_parse_kv(rest, text))
            else:
                raise DeltaError(f"unknown delta directive: {directive!r}")

    def _read_file(self, length, fields):
        for key in ("path", "sha256", "mtime", "ver"):
            if key not in fields:
                raise DeltaError(f"{FILE_DIRECTIVE} header missing {key}")
        validate_rel_path(fields["path"])
        if not _UINT_RE.match(fields["mtime"]):
            raise DeltaError(f"malformed mtime for {fields['path']!r}")
        data = self._stream.read(length)
        if len(data) != length:
            raise DeltaError(f"truncated delta payload for {fields['path']!r}")
        actual = hashlib.sha256(data).hexdigest()
        if actual != fields["sha256"]:
            raise DeltaError(f"sha256 mismatch for {fields['path']!r}")
        return {
            "type": "file",
            "path": fields["path"],
            "sha256": fields["sha256"],
            "mtime": int(fields["mtime"]),
            "ver": parse_ver(fields["ver"]),
            "data": data,
        }

    def _deletion(self, fields):
        for key in ("path", "mtime", "ver"):
            if key not in fields:
                raise DeltaError(f"{DEL_DIRECTIVE} header missing {key}")
        validate_rel_path(fields["path"])
        if not _UINT_RE.match(fields["mtime"]):
            raise DeltaError(f"malformed mtime for {fields['path']!r}")
        return {
            "type": "deletion",
            "path": fields["path"],
            "mtime": int(fields["mtime"]),
            "ver": parse_ver(fields["ver"]),
        }


def iter_delta(data):
    """Convenience: read events from a bytes payload."""
    return DeltaReader(io.BytesIO(data)).events()


def build_delta(events):
    """Convenience: build a delta from an iterable of writer calls.

    ``events`` is a sequence of dicts with ``type`` (``file`` or
    ``deletion``) and the matching fields for :class:`DeltaWriter`.
    """
    writer = DeltaWriter()
    for event in events:
        if event["type"] == "file":
            writer.add_file(
                event["path"],
                event["data"],
                mtime=event["mtime"],
                ver=event["ver"],
                sha256=event.get("sha256"),
            )
        elif event["type"] == "deletion":
            writer.add_deletion(event["path"], mtime=event["mtime"], ver=event["ver"])
        else:
            raise DeltaError(f"unknown delta event type: {event['type']!r}")
    return writer.getvalue()
