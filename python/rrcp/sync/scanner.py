"""Share scanner — SPEC.md §6.1.

Walks a share's local root, hashes files, and updates the share index.
Outbound scanners MUST ignore Syncthing coexistence paths
(``.syncthing.*.tmp``, ``.stfolder``, ``.stversions``) and the RRCP
staging directory (``.rrcp-tmp``) in addition to the index's configured
``ignore=`` patterns. Files larger than ``max_file_bytes`` are skipped,
not versioned. Only content changes (SHA-256 or size) bump version
vectors; unchanged files are left alone so re-scanning is idempotent.
"""

import fnmatch
import hashlib
import os
import time

from .index import EMPTY_SHA256

#: Patterns never synced, matching basenames or relative paths (§6.1).
MANDATORY_IGNORE = (".rrcp-tmp", ".stfolder", ".stversions", ".syncthing.*.tmp")

HASH_CHUNK_BYTES = 1048576


class ScanResult:
    """Outcome of one scanner pass over a share root."""

    def __init__(self, changed, skipped):
        self.changed = changed  #: entries whose version vector was bumped
        self.skipped = skipped  #: paths excluded (too large)


def is_ignored(relpath, patterns):
    """Return True if *relpath* matches the mandatory or configured patterns."""
    name = os.path.basename(relpath)
    for pattern in tuple(patterns) + MANDATORY_IGNORE:
        if fnmatch.fnmatch(name, pattern) or fnmatch.fnmatch(relpath, pattern):
            return True
    return False


def hash_file(path, chunk_size=HASH_CHUNK_BYTES):
    """Return the SHA-256 hex digest of *path*, read in chunks."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            block = handle.read(chunk_size)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def _rel(path, root):
    rel = os.path.relpath(path, root).replace(os.sep, "/")
    return "" if rel == "." else rel[2:] if rel.startswith("./") else rel


class ShareScanner:
    """Scans *root* against *index*; mutates the index in place."""

    def __init__(self, index, root, now=None):
        self.index = index
        self.root = root
        self._now = now

    def _time(self):
        if self._now is None:
            return int(time.time())
        if callable(self._now):
            return int(self._now())
        return int(self._now)

    def scan(self):
        """Run one pass; returns a :class:`ScanResult`."""
        changed = []
        skipped = []
        seen = set()
        for dirpath, dirnames, filenames in os.walk(self.root):
            rel_dir = _rel(dirpath, self.root)
            dirnames[:] = sorted(
                name
                for name in dirnames
                if not is_ignored(f"{rel_dir}/{name}" if rel_dir else name, self.index.ignore)
            )
            for filename in sorted(filenames):
                rel = f"{rel_dir}/{filename}" if rel_dir else filename
                if is_ignored(rel, self.index.ignore):
                    continue
                full = os.path.join(dirpath, filename)
                if os.path.islink(full):
                    # §8: a symlinked file would be read (and its target
                    # exfiltrated into the manifest) or replaced on write;
                    # never version symlinks
                    continue
                size = os.path.getsize(full)
                if size > self.index.max_file_bytes:
                    skipped.append(rel)
                    continue
                digest = hash_file(full)
                mtime = int(os.path.getmtime(full))
                entry = self.index.entries.get(rel)
                if entry is None or entry.deleted:
                    entry = self.index.bump_entry(
                        rel, sha256=digest, mtime=mtime, size=size, deleted=False
                    )
                    changed.append(entry)
                elif entry.sha256 != digest or entry.size != size:
                    entry = self.index.bump_entry(rel, sha256=digest, mtime=mtime, size=size)
                    changed.append(entry)
                else:
                    entry.mtime = mtime
                seen.add(rel)
        for path, entry in sorted(self.index.entries.items()):
            if entry.deleted or path in seen:
                continue
            tombstone = self.index.bump_entry(
                path, sha256=EMPTY_SHA256, mtime=self._time(), size=0, deleted=True
            )
            changed.append(tombstone)
        return ScanResult(changed=changed, skipped=skipped)
