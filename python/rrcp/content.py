"""Content-sync receiver — profiles/content-sync.md §4.1.

Parses ``#!``-delimited batch streams (the file-sync §6.2 convention) and
applies slot, event, item, and article records into a client-side content
store. The store is plain text under the content root, mirroring the
gateway's §1 layout: clients never mount the gateway's store — they
materialize received records here.

Structural-only interpretation (§6): the receiver parses block headers
and the minimal ndb fields it needs (``rev=``, ``cursor=``); record
payloads are stored verbatim. Rendered views are the client host's job.
"""

import hashlib
import os
import re
import time

BLOCK_HEADER_RE = re.compile(
    r"^#! (?P<kind>[a-z]+) (?P<length>\d+)(?: (?P<fields>.*))?$"
)
FIELD_RE = re.compile(r"(?P<key>[a-z0-9_]+)=(?P<value>\S+)")
NDB_REV_RE = re.compile(r"^rev=(\d+)$", re.MULTILINE)

#: Block kinds this receiver understands; unknown kinds are skipped
#: (forward compatibility) but their bytes are still consumed.
KNOWN_KINDS = ("slot", "event", "item", "article")

#: Per-block application outcomes: applied (stored), stale (an older
#: revision/cursor than what the store already holds), invalid (a
#: malformed record — dropped alone per the Dacar §11.2.4 batch
#: precedent, but counted separately from stale in the stats).
APPLIED = "applied"
STALE = "stale"
INVALID = "invalid"

_PLURAL = {"slot": "slots", "event": "events", "item": "items", "article": "articles"}


class BatchBlock:
    """One ``#!``-delimited record from a batch stream."""

    def __init__(self, kind, fields, payload, sha256):
        self.kind = kind
        self.fields = fields  # dict of the header's key=value pairs
        self.payload = payload  # the record's raw bytes
        self.sha256 = sha256

    def __repr__(self):
        return f"BatchBlock({self.kind}, {self.fields})"


class BatchParseError(ValueError):
    """The batch stream violates the §4.1 framing."""


def parse_batch(payload):
    """Parse a batch stream into ``(blocks, refs)``.

    *blocks* is a list of :class:`BatchBlock`; *refs* is the trailing
    reference manifest as ``(slot, url_hash)`` pairs (§3.4). Raises
    :class:`BatchParseError` on framing violations or a sha256 mismatch.
    """
    blocks = []
    refs = []
    seen_refs = False
    position = 0
    view = payload
    while position < len(view):
        line_end = view.find(b"\n", position)
        if line_end == -1:
            line_end = len(view)
        line = view[position:line_end].decode("utf-8", "replace").strip()
        position = line_end + 1 if line_end < len(view) else len(view)
        if not line:
            continue
        if line.startswith("refs="):
            seen_refs = True
            for token in line[len("refs=") :].split():
                if ":" not in token:
                    raise BatchParseError(f"malformed ref entry: {token!r}")
                slot, _, url_hash = token.partition(":")
                refs.append((slot, url_hash))
            continue
        if seen_refs and re.fullmatch(r"[a-z0-9-]+:[0-9a-f]{16}", line):
            # newline-continued refs entries (§4.1): bare slot:hash pairs
            slot, _, url_hash = line.partition(":")
            refs.append((slot, url_hash))
            continue
        match = BLOCK_HEADER_RE.match(line)
        if not match:
            raise BatchParseError(f"unparseable batch line: {line[:60]!r}")
        kind = match.group("kind")
        length = int(match.group("length"))
        fields = dict(FIELD_RE.findall(match.group("fields") or ""))
        payload_bytes = view[position : position + length]
        if len(payload_bytes) < length:
            raise BatchParseError(f"truncated {kind} block: declared {length}, got {len(payload_bytes)}")
        position += length
        expected = fields.get("sha256")
        if expected:
            actual = hashlib.sha256(payload_bytes).hexdigest()
            if actual != expected:
                raise BatchParseError(f"{kind} block sha256 mismatch")
        blocks.append(BatchBlock(kind, fields, payload_bytes, expected))
    return blocks, refs


def _read_ndb_rev(path):
    """The ``rev=`` value of an ndb file, or None when absent/corrupt."""
    try:
        with open(path, "r") as handle:
            match = NDB_REV_RE.search(handle.read())
        return int(match.group(1)) if match else None
    except OSError:
        return None


def _atomic_write(path, data):
    directory = os.path.dirname(path)
    os.makedirs(directory, exist_ok=True)
    staging = path + ".tmp"
    with open(staging, "wb") as handle:
        handle.write(data)
    os.replace(staging, path)


class ContentStore:
    """Client-side materialized content store (profiles/content-sync.md §1).

    Layout under *root*: ``slots/`` (replace), ``events/`` (ttl),
    ``items/<slot>/`` (append), ``web/<url_hash>/`` (the article pool),
    and ``state/`` (cursors, refs).
    """

    def __init__(self, root, now=None):
        self.root = root
        self._now = now

    def _time(self):
        if self._now is None:
            return int(time.time())
        if callable(self._now):
            return int(self._now())
        return int(self._now)

    def apply_batch(self, payload):
        """Apply one batch; returns a stats dict.

        Stats: ``slots``, ``events``, ``items``, ``articles`` (applied
        counts), ``stale`` (skipped: older rev/cursor), ``refs`` (the
        reference pairs reconciled).
        """
        blocks, refs = parse_batch(payload)
        stats = {
            "slots": 0,
            "events": 0,
            "items": 0,
            "articles": 0,
            "stale": 0,
            "invalid": 0,
            "refs": len(refs),
        }
        for block in blocks:
            if block.kind == "slot":
                outcome = self._apply_slot(block)
            elif block.kind == "event":
                outcome = self._apply_event(block)
            elif block.kind == "item":
                outcome = self._apply_item(block)
            elif block.kind == "article":
                outcome = self._apply_article(block)
            else:
                continue  # unknown kinds are skipped (forward compat)
            if outcome == APPLIED:
                stats[_PLURAL[block.kind]] += 1
            else:
                stats[outcome] += 1
        if refs:
            self._reconcile_refs(refs)
        return stats

    # -- record classes -----------------------------------------------------

    def _apply_slot(self, block):
        """Replace-class: store only when the revision is strictly newer."""
        name = block.fields.get("name")
        rev = block.fields.get("rev")
        if not name or rev is None or not str(rev).isdigit():
            return INVALID
        path = os.path.join(self.root, "slots", name + ".ndb")
        current = _read_ndb_rev(path)
        if current is not None and int(rev) <= current:
            return STALE
        _atomic_write(path, block.payload)
        return APPLIED

    def _apply_event(self, block):
        """Ttl-class: one file per canonical event id; overwrite on update."""
        event_id = block.fields.get("id")
        if not event_id or not all(c.isalnum() or c in "-_" for c in event_id):
            return INVALID
        _atomic_write(os.path.join(self.root, "events", event_id + ".ndb"), block.payload)
        return APPLIED

    def _apply_item(self, block):
        """Append-class: dedup by the slot's monotonic cursor."""
        slot = block.fields.get("slot")
        cursor = block.fields.get("cursor")
        if (
            not slot
            or cursor is None
            or not str(cursor).isdigit()
            or not slot.replace("-", "").isalnum()
        ):
            return INVALID
        cursor = int(cursor)
        cursors = os.path.join(self.root, "state", "cursors.ndb")
        current = _read_key(cursors, "cursor:" + slot)
        if current is not None and cursor <= int(current):
            return STALE
        _atomic_write(
            os.path.join(self.root, "items", slot, f"{cursor}.ndb"), block.payload
        )
        _write_key(cursors, "cursor:" + slot, str(cursor))
        return APPLIED

    def _apply_article(self, block):
        """Replace-class pool object: store only when the revision is newer."""
        url_hash = block.fields.get("url_hash")
        rev = block.fields.get("rev")
        if (
            not url_hash
            or rev is None
            or not str(rev).isdigit()
            or len(url_hash) != 16
            or not all(c in "0123456789abcdef" for c in url_hash)
        ):
            return INVALID
        directory = os.path.join(self.root, "web", url_hash)
        meta_path = os.path.join(directory, "meta.ndb")
        current = _read_ndb_rev(meta_path)
        if current is not None and int(rev) <= current:
            return STALE
        _atomic_write(os.path.join(directory, "body.md"), block.payload)
        _atomic_write(
            meta_path,
            (
                f"url_hash={url_hash}\n"
                f"rev={rev}\n"
                f"payload_sha256={block.sha256 or hashlib.sha256(block.payload).hexdigest()}\n"
                f"updated={self._time()}\n"
            ).encode(),
        )
        return APPLIED

    def _reconcile_refs(self, refs):
        """Record the batch's retained pool references (§3.4).

        The client-side GC consumes this file; here it is a plain TSV of
        ``slot<TAB>url_hash`` pairs, rewritten wholesale per batch.
        """
        lines = "".join(f"{slot}\t{url_hash}\n" for slot, url_hash in refs)
        _atomic_write(os.path.join(self.root, "state", "refs.tsv"), lines.encode())


def _read_key(path, key):
    """Read one ``key=value`` line from an ndb file, or None."""
    try:
        with open(path, "r") as handle:
            for line in handle:
                if line.startswith(key + "="):
                    return line[len(key) + 1 :].strip()
    except OSError:
        pass
    return None


def _write_key(path, key, value):
    """Append-or-replace one ``key=value`` line in an ndb file."""
    lines = []
    try:
        with open(path, "r") as handle:
            lines = [line for line in handle.read().splitlines() if not line.startswith(key + "=")]
    except OSError:
        pass
    lines.append(f"{key}={value}")
    _atomic_write(path, ("\n".join(lines) + "\n").encode())
