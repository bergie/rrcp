"""Share index and version vectors — SPEC.md §6.1.

Each synced share maintains a plain-text ndb index (``state/sync-<share>.ndb``)
with a header block, a blank line, and per-file lines sorted lexicographically
by relative path:

    share=notes
    root=/notes
    node=tdeck
    seq=42
    max_file_bytes=65536
    ignore=.* *.tmp *.sync-conflict-*

    path=gear/anchor-watch.md sha256=... mtime=... size=... ver=tdeck:12,lilleoe:8 deleted=0

Version vectors (``ver``) are comma-separated ``<node>:<counter>`` pairs
tracking causal edit history per file. Deleted files stay in the index as
tombstones (``deleted=1``) for the deletion horizon so offline nodes
propagate deletions reliably before garbage collection.
"""

import hashlib
import re

from .fields import format_fields, quote_value, tokenize

DELETION_HORIZON_SECONDS = 3628800  #: 42 days (SPEC.md §6.1)

#: Tombstones carry the empty-string digest: the file content is gone, but
#: the line format stays uniform.
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()

#: Default outbound/inbound ignore patterns (§6.1 host coexistence).
DEFAULT_IGNORE = (".*", "*.tmp", "*.sync-conflict-*")

_HEADER_FIELDS = ("share", "root", "node", "seq", "max_file_bytes", "ignore")
_ENTRY_FIELDS = ("path", "sha256", "mtime", "size", "ver", "deleted")
_UINT_RE = re.compile(r"^[0-9]+$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_NODE_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z_-]*$")


class ShareIndexError(ValueError):
    """A share index is malformed."""


class Verdict:
    """Version vector comparison outcomes."""

    EQUAL = "equal"
    NEWER = "newer"  # a strictly newer than b
    OLDER = "older"  # a strictly older than b
    CONFLICT = "conflict"  # incomparable (concurrent modification)


def parse_ver(value):
    """Parse ``tdeck:12,lilleoe:8`` into ``{"tdeck": 12, "lilleoe": 8}``."""
    vector = {}
    for pair in value.split(","):
        pair = pair.strip()
        if not pair:
            continue
        node, sep, counter = pair.partition(":")
        if not sep or not _NODE_RE.match(node) or not _UINT_RE.match(counter):
            raise ShareIndexError(f"malformed version vector entry: {pair!r}")
        vector[node] = int(counter)
    return vector


def format_ver(vector):
    """Serialize a version vector, node names sorted for stability."""
    return ",".join(f"{node}:{vector[node]}" for node in sorted(vector))


def compare_vectors(a, b):
    """Compare two version vectors per SPEC.md §6.2's three-way verdict."""
    if a == b:
        return Verdict.EQUAL
    a_dominates = all(a.get(node, 0) >= counter for node, counter in b.items())
    b_dominates = all(b.get(node, 0) >= counter for node, counter in a.items())
    if a_dominates and b_dominates:
        return Verdict.EQUAL
    if a_dominates:
        return Verdict.NEWER
    if b_dominates:
        return Verdict.OLDER
    return Verdict.CONFLICT


class FileEntry:
    """One ``path=...`` line of the share index."""

    def __init__(self, path, sha256, mtime, size, ver, deleted=False):
        if (
            not path
            or path.startswith("/")
            or ".." in path.split("/")
            or any(ch in path for ch in ("\\", "\n", "\r", "\x00"))
        ):
            raise ShareIndexError(f"unsafe share path: {path!r}")
        if not _SHA256_RE.match(sha256):
            raise ShareIndexError(f"malformed sha256 for {path!r}")
        self.path = path
        self.sha256 = sha256
        self.mtime = int(mtime)
        self.size = int(size)
        self.ver = dict(ver)
        self.deleted = bool(deleted)

    @classmethod
    def from_line(cls, line):
        try:
            fields = dict(tokenize(line))
        except ValueError as exc:
            raise ShareIndexError(str(exc)) from exc
        for key in _ENTRY_FIELDS:
            if key not in fields:
                raise ShareIndexError(f"index entry missing {key}: {line!r}")
        if not _UINT_RE.match(fields["mtime"]) or not _UINT_RE.match(fields["size"]):
            raise ShareIndexError(f"malformed timestamps in: {line!r}")
        if fields["deleted"] not in ("0", "1"):
            raise ShareIndexError(f"malformed deleted flag in: {line!r}")
        return cls(
            path=fields["path"],
            sha256=fields["sha256"],
            mtime=int(fields["mtime"]),
            size=int(fields["size"]),
            ver=parse_ver(fields["ver"]),
            deleted=fields["deleted"] == "1",
        )

    def to_line(self):
        return format_fields(
            (
                ("path", self.path),
                ("sha256", self.sha256),
                ("mtime", self.mtime),
                ("size", self.size),
                ("ver", format_ver(self.ver)),
                ("deleted", 1 if self.deleted else 0),
            )
        )

    def compare(self, other):
        """Three-way verdict against another entry's version vector."""
        return compare_vectors(self.ver, other.ver)


class SyncIndex:
    """A parsed share index: header block plus sorted per-file entries."""

    def __init__(
        self,
        share,
        root,
        node,
        seq=0,
        max_file_bytes=65536,
        ignore=None,
        entries=None,
    ):
        if not _NODE_RE.match(node):
            raise ShareIndexError(f"malformed node name: {node!r}")
        self.share = share
        self.root = root
        self.node = node
        self.seq = int(seq)
        self.max_file_bytes = int(max_file_bytes)
        self.ignore = tuple(ignore) if ignore is not None else DEFAULT_IGNORE
        self.entries = dict(entries or {})

    @classmethod
    def parse(cls, text):
        """Parse an ndb share index; entries must sort by path."""
        header_blob, sep, entry_blob = text.partition("\n\n")
        if not sep:
            raise ShareIndexError("share index missing blank line after header")
        header = {}
        for raw_line in header_blob.split("\n"):
            if not raw_line:
                continue
            key, eq, value = raw_line.partition("=")
            if not eq or not key:
                raise ShareIndexError(f"malformed header line: {raw_line!r}")
            header[key] = value
        for key in ("share", "root", "node"):
            if not header.get(key):
                raise ShareIndexError(f"share index missing {key}")
        entries = {}
        for raw_line in entry_blob.split("\n"):
            if not raw_line:
                continue
            entry = FileEntry.from_line(raw_line)
            if entry.path in entries:
                raise ShareIndexError(f"duplicate index path: {entry.path!r}")
            entries[entry.path] = entry
        seq_raw = header.get("seq", "0")
        if not _UINT_RE.match(seq_raw):
            raise ShareIndexError(f"malformed seq: {seq_raw!r}")
        max_raw = header.get("max_file_bytes", "65536")
        if not _UINT_RE.match(max_raw):
            raise ShareIndexError(f"malformed max_file_bytes: {max_raw!r}")
        ignore = tuple(part for part in header.get("ignore", "").split(" ") if part)
        return cls(
            share=header["share"],
            root=header["root"],
            node=header["node"],
            seq=int(seq_raw),
            max_file_bytes=int(max_raw),
            ignore=ignore or None,
            entries=entries,
        )

    def serialize(self):
        """Return the ndb text; entries serialize sorted lexicographically."""
        lines = [
            f"share={self.share}",
            f"root={self.root}",
            f"node={self.node}",
            f"seq={self.seq}",
            f"max_file_bytes={self.max_file_bytes}",
            f"ignore={' '.join(self.ignore)}",
            "",
        ]
        lines.extend(self.entries[path].to_line() for path in sorted(self.entries))
        return "\n".join(lines) + "\n"

    def bump_seq(self):
        self.seq += 1
        return self.seq

    def bump_entry(self, path, *, sha256="", mtime=0, size=0, deleted=False):
        """Record a local edit: bump this node's counter for *path*.

        Creates or replaces the entry; a tombstone keeps the previous
        version vector and increments it so deletions propagate (§6.1).
        """
        existing = self.entries.get(path)
        if existing is None:
            ver = {self.node: 1}
        else:
            ver = dict(existing.ver)
            ver[self.node] = ver.get(self.node, 0) + 1
        entry = FileEntry(
            path=path,
            sha256=sha256 or EMPTY_SHA256 if deleted else sha256,
            mtime=mtime,
            size=size,
            ver=ver,
            deleted=deleted,
        )
        self.entries[path] = entry
        return entry

    def prune_tombstones(self, now, horizon=DELETION_HORIZON_SECONDS):
        """Drop tombstones older than the deletion horizon (§6.1, §9-style GC)."""
        expired = [
            path
            for path, entry in self.entries.items()
            if entry.deleted and now - entry.mtime > horizon
        ]
        for path in expired:
            del self.entries[path]
        return expired
