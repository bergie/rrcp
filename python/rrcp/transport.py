"""RNS convergence layer adapter — SPEC.md §4.1.

Separates spool scheduling from link transport over Reticulum's
Link / Request / Resource primitives:

* **Small control jobs** (<= 380 bytes, e.g. ``sync-manifest``,
  ``sync-pull``) go over ``link.request("/rrcp/exec", envelope)`` for a
  single-packet round trip; the peer ingests, dispatches, and answers
  ``accepted:<id>`` synchronously.
* **Bulk data jobs** (e.g. ``sync-delta``) travel as RNS Resources, which
  provide transport encryption, integrity, and their own retry/reassembly;
  the peer ingests the envelope when the resource concludes.
* **Opportunistic drain**: on every established link, eligible ``tx/``
  jobs (grade within the link's ``max_grade``, size within ``max_bytes``)
  are sent in lexicographical order, skipping expired jobs.

The peer's link identity (attested via ``link.identify``) is passed to
the dispatcher as the authenticated sender, so Dacar caps are granted
against RNS Identity hashes — not against the envelope's transport
``src`` field, which only addresses the transport destination.

Byte-offset resume (§4.1 reactive fragmentation) is deferred: RNS
Resources already retransmit failed parts internally, so a failed
transfer restarts cleanly at the envelope level.
"""

import os
import threading
import time

import RNS

from .custody import build_report, emit_acknowledgements
from .envelope import EnvelopeError
from .grades import is_eligible
#: Path registered for small control jobs (§4.1).
EXEC_PATH = "/rrcp/exec"

#: Jobs up to this size go over link.request() (§4.1).
SMALL_JOB_BYTES = 380

#: The per-drain-pass budget on grade-A jobs: once this many priority
#: sends succeed in one pass, the rest wait for the next pass so grade-G
#: bulk (deltas, content-sync batches) always gets drain time. Flash (0)
#: is exempt — safety traffic is never budgeted.
A_GRADE_BUDGET = 32

#: Default retransmit timeout for custody jobs awaiting CCS acceptance
#: (§4.2, configurable via the ``custody_retry`` option).
CUSTODY_RETRY_SECONDS = 300

#: Minimum spacing between path requests for one peer (seconds). Path
#: requests are proof-of-work stamped on RNS >= 1.6.2, so a leaf client
#: behind a transport hop re-asks at most once per window instead of on
#: every dial cycle.
PATH_REQUEST_WINDOW_SECONDS = 60.0


class Transport:
    """One RNS destination driving a spool (§4.1 primary CLA).

    Server side: announces an ``IN`` destination, accepts links, answers
    ``/rrcp/exec`` requests, and receives bulk envelopes as Resources —
    everything is ingested through ``Spool.receive`` and dispatched
    immediately. Client side: ``connect()`` opens a link to a peer
    destination hash (learned from its announce) and drains ``tx/``.
    """

    def __init__(
        self,
        identity,
        spool,
        dispatcher=None,
        max_grade="z",
        max_bytes=None,
        app_name="rrcp",
        aspect="transport",
        now=None,
        stamps=True,
        custody_retry=CUSTODY_RETRY_SECONDS,
    ):
        # RNS 1.6 announce stamps are proof-of-work mined at announce time
        # (tens of seconds per destination at the default target value),
        # and RNS >= 1.6.2 receivers enforce stamps on incoming announces
        # by default. Production operation stamps and enforces; tests and
        # CI opt out for speed (stamps=False), which is fleet-consistent:
        # a node that does not stamp its own announces must also accept
        # unstamped announces from peers, or the mixed fleet silently
        # filters traffic.
        RNS.Transport.STAMP_DESTINATIONS = bool(stamps)
        for attr in ("STAMPS_ENFORCED", "LR_STAMPS_ENFORCED"):
            if hasattr(RNS.Transport, attr):
                setattr(RNS.Transport, attr, bool(stamps))
        # RNS >= 1.6.2 mints announce and link-request stamps in forked
        # worker processes on Linux: the worker manager on Python >= 3.14
        # and job_linux's direct fork otherwise. Forking from the stamper
        # thread while RNS's RPC threads are live intermittently
        # deadlocks the children (0% CPU, stamps never complete — link
        # establishment and announces stall). Force the in-process
        # single-core stamper for every cost: deterministic, no fork.
        # Announce stamps are cached and minted once; link keystamps cost
        # a one-time second-scale delay per peer link.
        try:
            from RNS import Stamps as RNS_Stamps
            RNS_Stamps.USE_WORKER_MANAGER = False
            RNS_Stamps.POOLING_THRESHOLD_COST = 999
            RNS_Stamps.KEYSTAMP_POOLING_THRESHOLD = 999
        except ImportError:
            pass
        self.identity = identity
        self.spool = spool
        self.dispatcher = dispatcher
        self.max_grade = max_grade
        self.max_bytes = max_bytes
        self.custody_retry = custody_retry
        self._now = now
        self.links = []
        self.dial_attempts = {}  # peer destination hash -> monotonic time
        self.path_requests = {}  # peer destination hash -> monotonic time
        self.events = []  # (kind, detail) tuples for tests and status
        # drain runs from both the daemon loop and RNS callback threads;
        # re-entrancy would double-send jobs (caught by seen/ dedup on the
        # peer, but wasteful), so concurrent drains are skipped
        self._drain_lock = threading.Lock()
        self._app_name = app_name
        self._aspect = aspect
        self.destination = RNS.Destination(
            identity, RNS.Destination.IN, RNS.Destination.SINGLE, app_name, aspect
        )
        self.destination.set_link_established_callback(self._link_established)
        self.destination.register_request_handler(
            EXEC_PATH, self._exec_request, allow=RNS.Destination.ALLOW_ALL
        )

    @property
    def destination_hash(self):
        return self.destination.hash

    def announce(self):
        self.destination.announce()

    def connect(self, destination_hash):
        """Open a link to a peer announced destination hash (§4.1).

        The peer's identity is recalled from the local announce table and
        the outbound destination rebuilt with the same app aspects, so its
        hash matches what the peer announced.
        """
        remote_identity = RNS.Identity.recall(bytes(destination_hash))
        if remote_identity is None:
            # Behind a transport hop (boundary-mode uplinks) peer announces
            # do not propagate to leaf clients — but path requests do, and
            # the path response carries the announce data. Ask the network
            # instead of waiting for an announce that never comes; the
            # next cycle's recall then succeeds. A path request is
            # proof-of-work stamped on RNS >= 1.6.2, so it is throttled to
            # one per peer per window — re-asking every dial cycle would
            # burn CPU for a peer that cannot answer yet.
            if self.recently_requested_path(destination_hash):
                pending = "path request pending"
            else:
                self.path_requests[bytes(destination_hash)] = time.monotonic()
                RNS.Transport.request_path(bytes(destination_hash))
                pending = "path requested"
            raise ConnectionError(
                "no announced identity known for "
                + bytes(destination_hash).hex()
                + f" ({pending})"
            )
        # A recalled identity with an expired path: RNS.Link waits for a
        # known path but never requests one, so the dial would hang
        # silently forever. Ask the network (throttled like the recall
        # failure above — the request is stamped on RNS >= 1.6.2); the
        # next cycle dials over the resolved path. No dial is recorded:
        # dial_attempts means "a link request is pending", and recording
        # here would make the daemon skip connect for the whole window
        # after the path has already arrived.
        if not RNS.Transport.has_path(bytes(destination_hash)):
            if self.recently_requested_path(destination_hash):
                pending = "path request pending"
            else:
                self.path_requests[bytes(destination_hash)] = time.monotonic()
                RNS.Transport.request_path(bytes(destination_hash))
                pending = "path requested"
            raise ConnectionError(
                "path to peer "
                + bytes(destination_hash).hex()
                + f" expired ({pending})"
            )
        # recorded only when a link request is actually going out: a
        # recall or path failure above is transient and retries on the
        # next cycle, while a dial past this point has a pending link
        # request that RNS times out on its own — no re-dial spam
        self.dial_attempts[bytes(destination_hash)] = time.monotonic()
        destination = RNS.Destination(
            remote_identity,
            RNS.Destination.OUT,
            RNS.Destination.SINGLE,
            self._app_name,
            self._aspect,
        )
        link = RNS.Link(destination)
        link.set_link_established_callback(self._outbound_established)
        return link

    # -- link lifecycle -------------------------------------------------------

    def _link_established(self, link):
        self.links.append(link)
        self.events.append(("link-established", link.get_remote_identity()))
        link.set_link_closed_callback(lambda closed: self._link_closed(closed))
        link.set_resource_strategy(RNS.Link.ACCEPT_APP)
        link.set_resource_callback(lambda resource: True)
        link.set_resource_concluded_callback(self._resource_concluded)
        # No drain here. RNS fires this callback on its packet-processing
        # thread; drain() blocks on job sends (up to the 30 s exec timeout,
        # longer for a stalled resource), and a blocked RNS thread freezes
        # ALL inbound processing of the process — announces, link requests
        # and resource part requests all stop arriving (observed live on
        # three nodes: the daemon froze minutes after its first link came
        # up, with a large backlog queued for the drain). The daemon loop
        # drains every cycle anyway, so the first send waits at most one
        # loop tick.

    def _link_closed(self, closed):
        """Prune a dead link so the daemon reconnects instead of draining
        into it forever (observed live: a restarted gateway left the peer
        holding a stale link and jobs stalled in tx/)."""
        try:
            self.links = [link for link in self.links if link != closed]
        except Exception:  # pylint: disable=broad-except
            pass
        self.events.append(("link-closed", None))

    def _outbound_established(self, link):
        self.links.append(link)
        self.events.append(("link-established", self.identity))
        link.set_link_closed_callback(lambda closed: self._link_closed(closed))
        link.set_resource_strategy(RNS.Link.ACCEPT_APP)
        link.set_resource_callback(lambda resource: True)
        link.set_resource_concluded_callback(self._resource_concluded)
        # attest our identity so the peer can authorize caps against it
        link.identify(self.identity)
        # No drain here: see _link_established — the daemon loop drains.

    def has_link_to(self, destination_hash):
        """True when an established link's identified peer matches
        *destination_hash* — a multi-peer node dials each peer
        independently, so "some link exists" must not suppress dials to
        the others."""
        wanted = bytes(destination_hash)
        for link in self.links:
            if self._remote_destination_hash(link) == wanted:
                return True
        return False

    def recently_dialled(self, destination_hash, window=60.0):
        """True when *destination_hash* was dialled within *window*
        seconds — pending link requests need no re-dial spam; RNS times
        them out on its own."""
        last = self.dial_attempts.get(bytes(destination_hash))
        if last is None:
            return False
        return (time.monotonic() - last) < window

    def recently_requested_path(self, destination_hash, window=PATH_REQUEST_WINDOW_SECONDS):
        """True when a path request for *destination_hash* went out within
        *window* seconds — path requests are proof-of-work stamped on
        RNS >= 1.6.2, so one per peer per window is the ceiling."""
        last = self.path_requests.get(bytes(destination_hash))
        if last is None:
            return False
        return (time.monotonic() - last) < window

    def _remote_destination_hash(self, link):
        """The remote end's ``rrcp.transport`` destination hash, or None."""
        remote = link.get_remote_identity() if link is not None else None
        if remote is None:
            return None
        try:
            return RNS.Destination.hash_from_name_and_identity("rrcp.transport", remote)
        except Exception:  # pylint: disable=broad-except
            return None

    # -- ingest (peer -> us) -----------------------------------------------

    def _exec_request(self, path, data, request_id, link_id, remote_identity, requested_at):
        """Handle a small control job pushed via ``link.request`` (§4.1)."""
        sender_hash = remote_identity.hash if remote_identity is not None else None
        envelope = self._ingest(bytes(data))
        if envelope is None:
            return b"rejected:malformed"
        receipts = self._dispatch(sender_hash, self._remote_destination_hash(self._link_by_id(link_id)))
        if self.spool is not None:
            emit_acknowledgements(self.spool, receipts, self.identity.hash, now=self._time())
        if receipts and receipts[0].status == "delivered":
            return f"accepted:{envelope.id}".encode()
        reason = receipts[0].reason if receipts and receipts[0].reason else "pending"
        return f"rejected:{reason}:{envelope.id}".encode()

    def _link_by_id(self, link_id):
        for link in self.links:
            try:
                if link.link_id == link_id or bytes(link.link_id) == bytes(link_id or b""):
                    return link
            except Exception:  # pylint: disable=broad-except
                continue
        return self.links[-1] if self.links else None

    def _resource_concluded(self, resource):
        if resource.status != RNS.Resource.COMPLETE:
            self.events.append(("resource-failed", None))
            return
        link = getattr(resource, "link", None)
        sender_hash = None
        sender_destination_hash = None
        if link is not None:
            remote = link.get_remote_identity()
            sender_hash = remote.hash if remote is not None else None
            sender_destination_hash = self._remote_destination_hash(link)
        data = resource.data
        # received resources expose either raw bytes or a file object over
        # the assembled spool file, depending on the RNS version
        if hasattr(data, "read"):
            data = data.read()
        envelope = self._ingest(bytes(data))
        if envelope is not None:
            receipts = self._dispatch(sender_hash, sender_destination_hash)
            if self.spool is not None:
                emit_acknowledgements(
                    self.spool, receipts, self.identity.hash, now=self._time()
                )

    def _ingest(self, data):
        """Ingest envelope bytes into rx/; returns the envelope or None."""
        try:
            envelope = self.spool.receive(data)
        except EnvelopeError as exc:
            self.events.append(("malformed", str(exc)))
            return None
        self.events.append(("received", envelope.id))
        return envelope

    def _dispatch(self, sender_hash=None, sender_destination_hash=None):
        if self.dispatcher is None:
            return []
        return self.dispatcher.process_rx(
            sender_hash=sender_hash, sender_destination_hash=sender_destination_hash
        )

    # -- drain (us -> peer) ---------------------------------------------------

    def drain(self, link, timeout=30):
        """Send eligible ``tx/`` jobs addressed to this link's peer (§4.1).

        Jobs are scanned in spool order, skipping those above the link's
        ``max_grade`` or ``max_bytes``, purging expired ones, and — when
        the remote's transport destination hash can be derived — skipping
        jobs addressed to a different destination, so a node with several
        links (sync peer + gateway) offers each job only where it belongs.
        Returns the list of job ids sent. Concurrent calls (daemon loop +
        RNS callback thread) are coalesced: a drain already in progress
        wins and the caller proceeds without sending.
        """
        if not self._drain_lock.acquire(blocking=False):
            return []
        try:
            return self._drain_locked(link, timeout)
        finally:
            self._drain_lock.release()

    def _drain_locked(self, link, timeout):
        remote_hash = self._remote_destination_hash(link)
        expired = self.spool.purge_expired(self._time())
        for envelope in expired:
            if envelope.has_flag("report-del"):
                self.spool.enqueue(
                    build_report(
                        envelope, "expired", self.identity.hash, now=self._time()
                    )
                )
        sent = []
        a_sent = 0
        for envelope, path in self.spool.jobs("tx"):
            if remote_hash is not None and envelope.fields["dst"] != remote_hash.hex():
                continue
            if not is_eligible(envelope.grade, self.max_grade):
                continue
            # Drain fairness: priority-then-FIFO order lets a steady stream
            # of grade-A traffic (periodic manifests) starve grade-G bulk
            # (deltas, batches) indefinitely — the bootstrap backlog sat
            # behind ~1500 manifests once. Flash (0) is never budgeted;
            # grade-A is capped per drain pass so the pass reaches grade G.
            if envelope.grade == "A" and a_sent >= A_GRADE_BUDGET:
                continue
            with open(path, "rb") as handle:
                data = handle.read()
            if self.max_bytes is not None and len(data) > self.max_bytes:
                continue
            if len(data) <= SMALL_JOB_BYTES:
                ack = self._request_exec(link, data, timeout)
                if ack is None or not ack.startswith(b"accepted:"):
                    continue
                # the synchronous request ack is itself the acceptance
                # (§4.1); no custody copy needed regardless of flags
                os.remove(path)
                if envelope.grade == "A":
                    a_sent += 1
            else:
                if not self._send_resource(link, data, timeout):
                    continue
                if envelope.has_flag("custody"):
                    # the receiver's CCS (§4.2) clears the custody copy
                    # once the job lands; until then it is retained here
                    self.spool.to_custody(envelope)
                else:
                    os.remove(path)
            sent.append(envelope.id)
            self.events.append(("sent", envelope.id))
        return sent

    def prune_dead_links(self):
        """Drop links that left the ACTIVE state so the daemon re-dials.

        After a shared-instance restart (the RNS owner program restarting)
        established links are invalid but the closed callback may never
        fire; draining such a corpse fails every send with "Invalid link
        state" while ``not transport.links`` never sees an empty list, so
        no fresh link is ever dialed and tx/ grows unbounded (observed
        live). Links only enter ``self.links`` once established, so every
        entry here started ACTIVE — pruning non-ACTIVE ones can never kill
        a mid-handshake dial.
        """
        self.links = [link for link in self.links if link.status == RNS.Link.ACTIVE]
        return self.links

    def retry_custody(self, timeout=None):
        """Requeue ``custody/`` jobs unacknowledged past the retry timeout (§4.2)."""
        return self.spool.retry_stale_custody(self._time(), timeout or self.custody_retry)

    def _time(self):
        if self._now is None:
            return int(time.time())
        if callable(self._now):
            return int(self._now())
        return int(self._now)

    def _request_exec(self, link, data, timeout):
        """Send a small job over link.request(); returns the response bytes."""
        done = threading.Event()
        result = {}

        def response(request_receipt):
            result["response"] = request_receipt.response
            done.set()

        def failed(request_receipt):
            done.set()

        try:
            link.request(
                EXEC_PATH,
                data,
                response_callback=response,
                failed_callback=failed,
                timeout=timeout,
            )
        except Exception:  # pylint: disable=broad-except
            return None
        done.wait(timeout + 5)
        response = result.get("response")
        if isinstance(response, str):
            return response.encode()
        return response

    def _send_resource(self, link, data, timeout):
        """Send a bulk job as an RNS Resource; True when fully delivered.

        auto-compression is off: microReticulum-class MCU nodes cannot
        decompress bz2, so a compressed resource would strand the job on
        the constrained tier — the wire format stays byte-exact instead.
        """
        done = threading.Event()
        try:
            resource = RNS.Resource(data, link, auto_compress=False, callback=lambda r: done.set())
        except Exception:  # pylint: disable=broad-except
            return False
        done.wait(timeout)
        return resource.status == RNS.Resource.COMPLETE
