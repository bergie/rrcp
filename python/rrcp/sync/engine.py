"""Sync protocol verbs — SPEC.md §6.2.

The engine is the local half of folder sync for one share:

* **sync-manifest** — compare a remote manifest against the local index,
  yielding a pull list (remote strictly newer), an outbound delta batch
  (local strictly newer), and conflicts (incomparable version vectors).
* **sync-pull** — build a delta reply containing the requested paths.
* **sync-delta** — apply an inbound delta with atomic staging and
  conflict preservation: when a newer version arrives while local edits
  exist, the loser is preserved as
  ``<stem>.sync-conflict-<YYYYMMDD>-<HHMMSS>-<node>.<ext>``.

Deletion tombstones apply when they are strictly newer than the local
entry; stale or incomparable tombstones are ignored so content is never
destroyed by a divergent deletion.

Receiving is not an edit: applying an inbound delta adopts the incoming
version vector verbatim and never bumps the local node's counter.
"""

import hashlib
import io
import os
import time
import uuid

from .delta import DeltaError, DeltaReader, DeltaWriter, validate_rel_path
from .index import EMPTY_SHA256, FileEntry, Verdict, compare_vectors
from .scanner import ShareScanner, hash_file

STAGING_DIR = ".rrcp-tmp"


def conflict_name(path, node, now):
    """Syncthing-compatible conflict filename (§6.2 verb 1)."""
    stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime(now))
    stem, ext = os.path.splitext(path)
    return f"{stem}.sync-conflict-{stamp}-{node}{ext}"


def build_manifest(entries):
    """Serialize index entries into a sync-manifest payload (sorted lines)."""
    return (
        "\n".join(entry.to_line() for entry in sorted(entries, key=lambda e: e.path)) + "\n"
    ).encode("utf-8")


def parse_manifest(payload):
    """Parse a sync-manifest payload into FileEntry values."""
    entries = []
    for line in payload.decode("utf-8").split("\n"):
        if not line:
            continue
        entries.append(FileEntry.from_line(line))
    return entries


class ManifestDecision:
    """Outcome of comparing a remote manifest against the local index."""

    def __init__(self, pull, delta, conflicts):
        self.pull = pull  #: paths to request via sync-pull
        self.delta = delta  #: bytes of an outbound sync-delta (local newer)
        self.conflicts = conflicts  #: paths with incomparable version vectors


class ApplyResult:
    """Outcome of applying one inbound sync-delta."""

    def __init__(self):
        self.written = []  #: paths written (or version-adopted)
        self.deleted = []  #: paths tombstoned by a strictly newer deletion
        self.conflicts = []  #: (path, preserved conflict path) pairs
        self.rejected = []  #: paths where the local version is newer


class SyncEngine:
    """Local sync state machine for one share."""

    def __init__(self, index, root, now=None, persist_path=None):
        self.index = index
        self.root = root
        self.scanner = ShareScanner(index, root, now=now)
        self._now = now
        #: When set, the index is atomically re-written here after every
        #: mutating pass (scan, apply), so restarts resume from §6.1 state.
        self.persist_path = persist_path

    def _time(self):
        if self._now is None:
            return int(time.time())
        if callable(self._now):
            return int(self._now())
        return int(self._now)

    def scan(self):
        """Run the share scanner and return its :class:`ScanResult`."""
        result = self.scanner.scan()
        if result.changed:
            self.persist()
        return result

    def persist(self):
        """Atomically write the index to ``persist_path``, when configured."""
        if self.persist_path is None:
            return
        directory = os.path.dirname(self.persist_path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        staging = self.persist_path + ".tmp"
        with open(staging, "w") as handle:
            handle.write(self.index.serialize())
        os.replace(staging, self.persist_path)

    # -- sync-manifest (verb 1) ---------------------------------------------

    def manifest_payload(self):
        """The sync-manifest payload: this node's sorted index lines."""
        return build_manifest(self.index.entries.values())

    def receive_manifest(self, payload):
        """Compare a remote manifest and decide pulls, pushes, conflicts."""
        decision_pull = []
        conflicts = []
        writer = DeltaWriter()
        for entry in parse_manifest(payload):
            local = self.index.entries.get(entry.path)
            if local is None:
                if not entry.deleted:
                    decision_pull.append(entry.path)
                continue
            verdict = local.compare(entry)
            if verdict == Verdict.EQUAL:
                if local.sha256 != entry.sha256 or local.deleted != entry.deleted:
                    # same history but divergent content: resolve as conflict
                    conflicts.append(entry.path)
                    if not entry.deleted and not local.deleted:
                        decision_pull.append(entry.path)
                continue
            if verdict == Verdict.NEWER:
                self._stage_push(writer, local)
            elif verdict == Verdict.OLDER:
                # remote will push its delta; only request when it may not
                if not entry.deleted and entry.sha256 != local.sha256:
                    decision_pull.append(entry.path)
            else:
                conflicts.append(entry.path)
                if not entry.deleted and not local.deleted and entry.sha256 != local.sha256:
                    decision_pull.append(entry.path)
        return ManifestDecision(decision_pull, writer.getvalue(), conflicts)

    def _stage_push(self, writer, local):
        """Add a locally-newer entry to an outbound delta batch."""
        if local.deleted:
            writer.add_deletion(local.path, mtime=local.mtime, ver=local.ver)
            return
        full = os.path.join(self.root, local.path.replace("/", os.sep))
        if not os.path.exists(full):
            # entry says the file exists but it is gone locally: scan would
            # have tombstoned it, so nothing to push this round
            return
        writer.add_file(
            local.path,
            _read_file(full),
            mtime=local.mtime,
            ver=local.ver,
            sha256=local.sha256,
        )

    def build_push_delta(self, entries):
        """Build a sync-delta carrying the given (e.g. scan-changed) entries."""
        writer = DeltaWriter()
        for entry in entries:
            self._stage_push(writer, entry)
        return writer.getvalue()

    # -- sync-pull (verb 2) --------------------------------------------------

    def build_pull_delta(self, paths):
        """Build the sync-delta reply containing the requested paths."""
        writer = DeltaWriter()
        for path in paths:
            validate_rel_path(path)
            entry = self.index.entries.get(path)
            if entry is None or entry.deleted:
                continue
            full = os.path.join(self.root, path.replace("/", os.sep))
            if not os.path.exists(full):
                continue
            data = _read_file(full)
            writer.add_file(
                path,
                data,
                mtime=entry.mtime,
                ver=entry.ver,
                sha256=hashlib.sha256(data).hexdigest(),
            )
        return writer.getvalue()

    # -- sync-delta (verb 3) --------------------------------------------------

    def apply_delta(self, payload):
        """Apply an inbound sync-delta atomically (§6.1 writer rules)."""
        result = ApplyResult()
        for event in DeltaReader(io.BytesIO(payload)).events():
            if event["type"] == "file":
                self._apply_file(event, result)
            else:
                self._apply_deletion(event, result)
        if result.written or result.deleted or result.conflicts:
            self.persist()
        return result
        return result

    def _apply_file(self, event, result):
        path = event["path"]
        incoming_ver = event["ver"]
        incoming_sha = event["sha256"]
        full = os.path.join(self.root, path.replace("/", os.sep))
        local = self.index.entries.get(path)

        if local is not None and not local.deleted:
            disk_sha = hash_file(full) if os.path.exists(full) else None
            if disk_sha == incoming_sha:
                # content already matches; adopt the remote history verbatim
                if local.ver != incoming_ver or local.deleted:
                    self.index.entries[path] = _entry(path, incoming_sha, event, incoming_ver)
                    result.written.append(path)
                return
            verdict = compare_vectors(local.ver, incoming_ver)
            if verdict == Verdict.NEWER:
                result.rejected.append(path)
                return
            if verdict == Verdict.EQUAL:
                # same history, different content: keep ours (conflict noted
                # at manifest time), never silently overwrite
                result.rejected.append(path)
                return
            if verdict == Verdict.CONFLICT and os.path.exists(full):
                preserved = self._preserve_loser(full, path)
                result.conflicts.append((path, preserved))
        elif local is not None and local.deleted:
            if compare_vectors(local.ver, incoming_ver) == Verdict.NEWER:
                # our tombstone is strictly newer: the file stays deleted
                result.rejected.append(path)
                return

        self._atomic_write(full, event["data"])
        self.index.entries[path] = _entry(path, incoming_sha, event, incoming_ver)
        result.written.append(path)

    def _apply_deletion(self, event, result):
        path = event["path"]
        incoming_ver = event["ver"]
        local = self.index.entries.get(path)
        if local is None:
            self.index.entries[path] = _tombstone(path, event, incoming_ver)
            result.deleted.append(path)
            return
        if compare_vectors(local.ver, incoming_ver) is not Verdict.OLDER:
            # stale or incomparable tombstone: never destroy local content
            result.rejected.append(path)
            return
        full = os.path.join(self.root, path.replace("/", os.sep))
        self._ensure_parent_within_root(full)
        if os.path.exists(full):
            os.remove(full)
        self.index.entries[path] = _tombstone(path, event, incoming_ver)
        result.deleted.append(path)

    def _preserve_loser(self, full, path):
        """Preserve the local losing file under a conflict name (§6.2)."""
        self._ensure_parent_within_root(full)
        preserved = conflict_name(path, self.index.node, self._time())
        preserved_full = os.path.join(self.root, preserved.replace("/", os.sep))
        os.makedirs(os.path.dirname(preserved_full) or self.root, exist_ok=True)
        os.replace(full, preserved_full)
        return preserved

    def _ensure_parent_within_root(self, full):
        """§8 symlink containment: a write target's parent chain must
        resolve inside the share root.

        A symlinked directory component (e.g. ``root/link -> /elsewhere``)
        would otherwise let an inbound delta write — or a tombstone
        delete — anywhere on the host. The final component is safe:
        ``rename()``/``remove()`` operate on the link itself, never
        through it.
        """
        root = os.path.realpath(self.root)
        parent = os.path.dirname(full) or self.root
        real = os.path.realpath(parent)
        if real != root and not real.startswith(root + os.sep):
            raise DeltaError(f"share path escapes the share root: {full!r}")

    def _atomic_write(self, full, data):
        """Stage to ``<root>/.rrcp-tmp/<id>`` then rename() (§6.1)."""
        self._ensure_parent_within_root(full)
        directory = os.path.dirname(full) or self.root
        os.makedirs(directory, exist_ok=True)
        staging_dir = os.path.join(self.root, STAGING_DIR)
        os.makedirs(staging_dir, exist_ok=True)
        staging = os.path.join(staging_dir, uuid.uuid4().hex)
        with open(staging, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(staging, full)


def _entry(path, sha, event, ver):
    return FileEntry(
        path=path, sha256=sha, mtime=event["mtime"], size=len(event["data"]), ver=dict(ver)
    )


def _tombstone(path, event, ver):
    return FileEntry(
        path=path,
        sha256=EMPTY_SHA256,
        mtime=event["mtime"],
        size=0,
        ver=dict(ver),
        deleted=True,
    )


def _read_file(full):
    with open(full, "rb") as handle:
        return handle.read()
