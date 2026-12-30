/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * RNS convergence layer adapter — SPEC.md §4.1.
 *
 * Separates spool scheduling from link transport over Reticulum's
 * Link / Request / Resource primitives:
 *
 * - **Small control jobs** (<= 380 bytes, e.g. ``sync-manifest``,
 *   ``sync-pull``) go over ``link.request("/rrcp/exec", envelope)`` for
 *   a single-packet round trip; the peer ingests, dispatches, and
 *   answers ``accepted:<id>`` synchronously.
 * - **Bulk data jobs** (e.g. ``sync-delta``) travel as RNS Resources,
 *   which provide transport encryption, integrity, and their own
 *   retry/reassembly; the peer ingests the envelope when the resource
 *   concludes.
 * - **Opportunistic drain**: on every established link, eligible ``tx/``
 *   jobs (grade within the link's ``max_grade``, size within
 *   ``max_bytes``) are sent in lexicographical order, skipping expired
 *   jobs.
 *
 * The peer's link identity (attested via ``link.identify``) is passed
 * to the dispatcher as the authenticated sender, so Dacar caps are
 * granted against RNS Identity hashes — not against the envelope's
 * transport ``src`` field, which only addresses the transport
 * destination.
 *
 * Byte-offset resume (§4.1 reactive fragmentation) is deferred: RNS
 * Resources already retransmit failed parts internally, so a failed
 * transfer restarts cleanly at the envelope level.
 *
 * Pump model: microReticulum's native stack is driven by an explicit
 * ``Reticulum::loop()`` call — there is no background thread. This
 * Transport therefore pumps its Reticulum reference while waiting on
 * link/request completions, and one Transport instance is active per
 * process (the callbacks are C function pointers with no user-data
 * parameter, the same single-flight pattern the Dacar C++ port uses).
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#pragma once

#include <utility>

#include "Custody.h"
#include "Dispatcher.h"
#include "Spool.h"

#include <microReticulum/Destination.h>
#include <microReticulum/Identity.h>
#include <microReticulum/Link.h>
#include <microReticulum/Reticulum.h>

namespace Rrcp {

	// Path registered for small control jobs (§4.1).
	constexpr const char* EXEC_PATH = "/rrcp/exec";

	// Jobs up to this size go over link.request() (§4.1).
	constexpr size_t SMALL_JOB_BYTES = 380;

	// The per-drain-pass budget on grade-A jobs (drain fairness): once
	// this many priority sends succeed in one pass, the rest wait for the
	// next pass so grade-G bulk (deltas, content-sync batches) always
	// gets drain time. Flash (0) is exempt — safety traffic is never
	// budgeted. See drainBudgetAllows.
	constexpr uint32_t A_GRADE_BUDGET = 32;

	// Default retransmit timeout for custody jobs awaiting CCS acceptance
	// (§4.2, configurable via the ``custody_retry`` option).
	constexpr uint32_t CUSTODY_RETRY_SECONDS = 300;

	// Minimum spacing between path requests for one peer (seconds). Path
	// requests are proof-of-work stamped on RNS >= 1.6.2, so a leaf client
	// behind a transport hop re-asks at most once per window instead of on
	// every dial cycle.
	constexpr double PATH_REQUEST_WINDOW = 60.0;

	// The drain-fairness send decision (profiles/file-sync §5 grade
	// starvation): priority-then-FIFO spool order lets a steady stream of
	// grade-A traffic (periodic manifests) starve grade-G bulk
	// indefinitely, so grade-A is capped at A_GRADE_BUDGET sends per pass
	// — a budgeted job waits for the next pass, and every pass reaches
	// grade G. Flash (0) is never budgeted: safety traffic is exempt.
	// Pure so the embedded tier can unit-test the policy without a live
	// RNS link; drainLocked applies it per job.
	bool drainBudgetAllows(const std::string& grade, uint32_t aSent);

	// One RNS destination driving a spool (§4.1 primary CLA).
	//
	// Server side: announces an ``IN`` destination, accepts links, answers
	// ``/rrcp/exec`` requests, and receives bulk envelopes as Resources —
	// everything is ingested through Spool::receive and dispatched
	// immediately. Client side: connect() opens a link to a peer
	// destination hash (learned from its announce) and drains ``tx/``.
	class Transport {
		public:
			// Exactly one Transport may be active per process (see the pump
			// model note in the header comment).
			~Transport();

			Transport(
				RNS::Identity& identity,
				Spool* spool,
				Dispatcher* dispatcher,
				RNS::Reticulum& reticulum,
				const std::string& maxGrade = "z",
				int64_t maxBytes = -1,
				uint32_t custodyRetry = CUSTODY_RETRY_SECONDS,
				int64_t now = -1
			);

			const RNS::Bytes& destinationHash() const { return _destination.hash(); }

			// Re-announce periodically: announces are only propagated to
			// interfaces connected at announce time, and a peer may start
			// later (the daemon loop announces on its interval).
			void announce();

			// Open a link to a peer announced destination hash (§4.1) and
			// pump until it establishes (or returns an invalid link).
			// The peer's identity is recalled from the local announce table
			// and the outbound destination rebuilt with the same app
			// aspects, so its hash matches what the peer announced.
			RNS::Link connect(const RNS::Bytes& destinationHash, double timeout = 30.0);

			// Send eligible ``tx/`` jobs addressed to this link's peer (§4.1).
			//
			// Jobs are scanned in spool order, skipping those above the
			// link's ``max_grade`` or ``max_bytes``, purging expired ones,
			// and — when the remote's transport destination hash can be
			// derived — skipping jobs addressed to a different destination,
			// so a node with several links (sync peer + gateway) offers
			// each job only where it belongs. Returns the list of job ids
			// sent. Concurrent/overlapping drains are coalesced: a drain
			// already in progress wins and the caller proceeds without
			// sending.
	std::vector<std::string> drain(RNS::Link& link, double timeout = 30.0);

			// Requeue ``custody/`` jobs unacknowledged past the retry
			// timeout (§4.2).
			std::vector<Envelope> retryCustody(uint32_t timeout = 0);

			// (kind, detail) tuples for tests and status reporting.
			std::vector<std::pair<std::string, std::string>> events;

			// Links established since construction (both directions).
			std::vector<RNS::Link> links;

			// The callback model is C function pointers without user data
			// (single active Transport per process, pumped single-threaded),
			// so the routed handlers are public — they are invoked by the
			// static trampolines below and are not part of the API surface.
			void inboundLinkEstablished(RNS::Link& link);
			void outboundEstablished(RNS::Link& link);
			void linkClosed(RNS::Link& link);
			RNS::Bytes remoteDestinationHash(RNS::Link& link) const;

			// Ingest envelope bytes into rx/; returns the envelope id or "".
			std::string ingest(const RNS::Bytes& data);

			std::vector<Receipt> dispatch(
				const Rrcp::Bytes& senderHash = Bytes(),
				const Rrcp::Bytes& senderDestinationHash = Bytes()
			);

			std::string execRequest(
				const RNS::Bytes& data,
				const RNS::Bytes& linkId,
				const RNS::Identity& remoteIdentity
			);

			void resourceConcluded(const RNS::Resource& resource);

		private:
			RNS::Bytes requestExec(RNS::Link& link, const RNS::Bytes& data, double timeout);

			std::vector<std::string> drainLocked(RNS::Link& link, double timeout);

			uint32_t timeNow() const;

			// Ask the network for *destinationHash*'s path, throttled to one
			// per peer per PATH_REQUEST_WINDOW (path requests are
			// proof-of-work stamped on RNS >= 1.6.2). Returns the failure
			// reason suffix: "path requested" when a request went out,
			// "path request pending" within the window.
			std::string requestPathThrottled(const RNS::Bytes& destinationHash);

			RNS::Identity& _identity;
			Spool* _spool;
			Dispatcher* _dispatcher;
			RNS::Reticulum* _reticulum;
			std::string _maxGrade;
			int64_t _maxBytes;
			uint32_t _custodyRetry;
			int64_t _now;
			RNS::Destination _destination;
			// the most recently established inbound link — RNS::Resource
			// exposes no link accessor, and in the pump model at most one
			// inbound bulk transfer concludes at a time
			RNS::Link _lastInboundLink;
			bool _draining = false;

			// Path-request throttle (see PATH_REQUEST_WINDOW): peer
			// destination hash hex -> the OS time of the last request.
			std::map<std::string, double> _pathRequests;
	};

}
