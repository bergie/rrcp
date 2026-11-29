"""Spool directory architecture — SPEC.md §2.

All state transitions between queue directories use atomic ``rename()`` on
the same filesystem: new jobs are staged under ``tmp/`` and moved into
place with ``os.replace()``, so a crash never exposes a partially written
job. ``tx/`` ordering is plain lexicographical filename order, which the
§2.1 filename convention turns into priority-then-FIFO.
"""

import os
import re

from .envelope import EnvelopeError, MAX_ENVELOPE_BYTES, parse

#: Replay markers older than this are garbage-collected from ``seen/``.
#: Replay protection only needs to outlive any plausible retransmission;
#: 42 days mirrors the tombstone horizon (§6.1).
SEEN_HORIZON_SECONDS = 3628800

_SEEN_RE = re.compile(r"^[0-9a-f]{64}$|^[0-9a-f]{32}-[0-9a-f]{8}$")


class SpoolError(Exception):
    """A spool directory operation failed."""


class Spool:
    """A crash-safe RRCP spool rooted at *root* (SPEC.md §2)."""

    DIRECTORIES = ("tmp", "tx", "custody", "rx", "seen", "state")
    QUEUES = ("tx", "custody", "rx")

    def __init__(self, root):
        self.root = os.path.abspath(root)
        for name in self.DIRECTORIES:
            os.makedirs(os.path.join(self.root, name), exist_ok=True)

    def _dir(self, name):
        if name not in self.DIRECTORIES:
            raise SpoolError(f"unknown spool directory: {name}")
        return os.path.join(self.root, name)

    def enqueue(self, envelope):
        """Stage *envelope* under ``tmp/`` and atomically move it into ``tx/``.

        Returns the queued file path. Raises :class:`SpoolError` if a job
        with the same filename is already queued.
        """
        staging = os.path.join(self._dir("tmp"), envelope.filename)
        destination = os.path.join(self._dir("tx"), envelope.filename)
        if os.path.exists(destination):
            raise SpoolError(f"job already queued: {envelope.filename}")
        _write_sync(staging, envelope.serialize())
        os.replace(staging, destination)
        _fsync_dir(self._dir("tx"))
        return destination

    def jobs(self, queue="tx"):
        """Return ``(envelope, path)`` pairs from *queue*, priority-then-FIFO.

        Lexicographical filename order is the spool order (SPEC.md §2.1).
        Raises :class:`EnvelopeError` if a queued file is corrupt; a spool
        should never contain partial files thanks to atomic renames.
        """
        if queue not in self.QUEUES:
            raise SpoolError(f"not a job queue: {queue}")
        directory = self._dir(queue)
        jobs = []
        for name in sorted(os.listdir(directory)):
            if not name.endswith(".rrcp"):
                continue
            path = os.path.join(directory, name)
            with open(path, "rb") as handle:
                jobs.append((parse(handle.read()), path))
        return jobs

    def purge_expired(self, now):
        """Remove expired ``tx/`` jobs and return them for disposition reports.

        A job is expired once ``now > created + ttl`` (SPEC.md §3.1). The
        caller decides whether to emit ``REPORT_DELETION`` based on the
        returned envelopes' ``report-del`` flag.
        """
        expired = []
        for envelope, path in self.jobs("tx"):
            if envelope.expired(now):
                os.remove(path)
                expired.append(envelope)
        if expired:
            _fsync_dir(self._dir("tx"))
        return expired

    def to_custody(self, envelope):
        """Move a transmitted job from ``tx/`` to ``custody/`` (SPEC.md §4.2)."""
        source = os.path.join(self._dir("tx"), envelope.filename)
        if not os.path.exists(source):
            raise SpoolError(f"no such tx/ job: {envelope.filename}")
        destination = os.path.join(self._dir("custody"), envelope.filename)
        os.replace(source, destination)
        _fsync_dir(self._dir("custody"))
        return destination

    def retry_from_custody(self, envelope):
        """Copy an unacknowledged ``custody/`` job back to ``tx/`` (SPEC.md §4.2).

        The custody copy is retained until a CCS ``accepted`` arrives; if
        the job is already queued again, this is a no-op returning the
        existing ``tx/`` path.
        """
        source = os.path.join(self._dir("custody"), envelope.filename)
        if not os.path.exists(source):
            raise SpoolError(f"no such custody/ job: {envelope.filename}")
        with open(source, "rb") as handle:
            data = handle.read()
        envelope = parse(data)
        destination = os.path.join(self._dir("tx"), envelope.filename)
        if os.path.exists(destination):
            return destination
        staging = os.path.join(self._dir("tmp"), envelope.filename)
        _write_sync(staging, data)
        os.replace(staging, destination)
        _fsync_dir(self._dir("tx"))
        return destination

    def clear_custody(self, job_ids):
        """Remove ``custody/`` jobs acknowledged by a CCS (SPEC.md §4.2).

        Both ``accepted`` and terminal ``rejected`` entries clear the
        queue: retrying a cap-denied or expired job is pointless. The
        caller is responsible for verifying the ids belong to jobs the
        CCS sender could have received. Returns the removed job ids.
        """
        wanted = set(job_ids)
        removed = []
        for envelope, path in self.jobs("custody"):
            if envelope.id in wanted:
                os.remove(path)
                removed.append(envelope.id)
        if removed:
            _fsync_dir(self._dir("custody"))
        return removed

    def retry_stale_custody(self, now, timeout):
        """Requeue ``custody/`` jobs awaiting acceptance past *timeout* (§4.2).

        Age is measured by the custody file's mtime — the moment the job
        entered custody — not by the envelope's ``created``, which can be
        days old by the time it is first transmitted. Re-sending a job
        calls :meth:`to_custody` again, whose atomic replace refreshes
        the mtime and restarts the retry clock. Returns the retried
        envelopes.
        """
        directory = self._dir("custody")
        retried = []
        for name in sorted(os.listdir(directory)):
            if not name.endswith(".rrcp"):
                continue
            path = os.path.join(directory, name)
            try:
                age = now - os.path.getmtime(path)
            except OSError:
                continue
            if age <= timeout:
                continue
            with open(path, "rb") as handle:
                envelope = parse(handle.read())
            self.retry_from_custody(envelope)
            retried.append(envelope)
        return retried

    def has_seen(self, marker):
        """Return True if a replay marker exists in ``seen/`` (SPEC.md §5)."""
        _validate_seen_marker(marker)
        return os.path.exists(os.path.join(self._dir("seen"), marker))

    def receive(self, data):
        """Parse inbound envelope bytes and atomically move them into ``rx/``.

        Used by convergence layers and sneakernet ingest (§4.1, §4.3):
        the payload must parse, pass integrity verification, and fit the
        ingest bound (§8 resource bounds), otherwise :class:`EnvelopeError`
        is raised and nothing is written. Duplicate deliveries overwrite
        in ``rx/`` — replay protection happens at dispatch time against
        ``seen/`` (§5).
        """
        if len(data) > MAX_ENVELOPE_BYTES:
            raise EnvelopeError(f"envelope exceeds ingest bound: {len(data)} bytes")
        envelope = parse(data)
        staging = os.path.join(self._dir("tmp"), envelope.filename)
        _write_sync(staging, data)
        destination = os.path.join(self._dir("rx"), envelope.filename)
        os.replace(staging, destination)
        _fsync_dir(self._dir("rx"))
        return envelope

    def mark_seen(self, marker):
        """Create a zero-byte ``seen/`` marker for a committed job.

        *marker* is the payload ``sha256`` hex digest, or the alternative
        ``<src>-<id>`` form allowed by SPEC.md §5.
        """
        _validate_seen_marker(marker)
        path = os.path.join(self._dir("seen"), marker)
        with open(path, "ab"):
            pass
        return path

    def prune_seen(self, now, horizon=SEEN_HORIZON_SECONDS):
        """Delete ``seen/`` markers older than *horizon* (§5 GC).

        Markers must outlive any plausible retransmission — the longest
        job TTL plus custody retries — but they otherwise grow without
        bound. Uses the marker file's mtime; returns the removed names.
        """
        seen_dir = self._dir("seen")
        expired = []
        for name in sorted(os.listdir(seen_dir)):
            path = os.path.join(seen_dir, name)
            try:
                mtime = os.path.getmtime(path)
            except OSError:
                continue
            if now - mtime > horizon:
                os.remove(path)
                expired.append(name)
        return expired


def _validate_seen_marker(marker):
    if not isinstance(marker, str) or not _SEEN_RE.match(marker):
        raise SpoolError(f"malformed seen/ marker: {marker!r}")


def _write_sync(path, data):
    with open(path, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


def _fsync_dir(path):
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)
