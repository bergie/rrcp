/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Spool directory architecture — SPEC.md §2.
 *
 * All state transitions between queue directories use atomic rename() on
 * the same filesystem: new jobs are staged under tmp/ and moved into
 * place, so a crash never exposes a partially written job. tx/ ordering is
 * plain lexicographical filename order, which the §2.1 filename convention
 * turns into priority-then-FIFO.
 *
 * Every operation goes through the FileSystem seam so the same suites run
 * against POSIX loose files today and a store-backed adapter later.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#pragma once

#include <ctime>

#include <memory>

#include <string>

#include "Bytes.h"
#include "Envelope.h"
#include "Fs.h"

namespace Rrcp {

	// Replay markers older than this are garbage-collected from seen/.
	// Replay protection only needs to outlive any plausible retransmission;
	// 42 days mirrors the tombstone horizon (§6.1).
	constexpr time_t SEEN_HORIZON_SECONDS = 3628800;

	// True for a §5 seen/ marker: the payload sha256 hex digest, or the
	// alternative <src>-<id> form.
	bool isValidSeenMarker(const std::string& marker);

	/*
	A crash-safe RRCP spool rooted at *root* (SPEC.md §2).
	*/
	class Spool {
		public:
			static const char* const DIRECTORIES[];
			static const size_t DIRECTORIES_COUNT;
			static const char* const QUEUES[];
			static const size_t QUEUES_COUNT;

			// Creates the spool directory tree if missing.
			Spool(FileSystem* fs, const std::string& root);

			const std::string& root() const { return _root; }

			// The filesystem seam backing this spool (used by the §5
			// dispatcher for rx/ listing, removal, and xferlog accounting).
			FileSystem* fs() const { return _fs; }

			// Stage *envelope* under tmp/ and atomically move it into tx/.
			// Returns the queued file path. Throws Rrcp::Error if a job with
			// the same filename is already queued.
			std::string enqueue(const Envelope& envelope);

			// (envelope, path) pairs from *queue*, priority-then-FIFO.
			// Lexicographical filename order is the spool order (§2.1).
			// Throws Rrcp::Error if a queued file is corrupt.
			std::vector<std::pair<Envelope, std::string>> jobs(const std::string& queue = "tx");

			// Remove expired tx/ jobs and return them for disposition
			// reports. A job is expired once now > created + ttl (§3.1); the
			// caller decides whether to emit REPORT_DELETION based on the
			// returned envelopes' report-del flag.
			std::vector<Envelope> purgeExpired(uint32_t now);

			// Move a transmitted job from tx/ to custody/ (§4.2).
			std::string toCustody(const Envelope& envelope);

			// Copy an unacknowledged custody/ job back to tx/ (§4.2). The
			// custody copy is retained until a CCS accepted arrives; if the
			// job is already queued again, this is a no-op returning the
			// existing tx/ path.
			std::string retryFromCustody(const Envelope& envelope);

			// Remove custody/ jobs acknowledged by a CCS (§4.2). Both
			// accepted and terminal rejected entries clear the queue. The
			// caller is responsible for verifying the ids belong to jobs the
			// CCS sender could have received. Returns the removed job ids.
			std::vector<std::string> clearCustody(const std::vector<std::string>& jobIds);

			// Requeue custody/ jobs awaiting acceptance past *timeout* (§4.2).
			// Age is measured by the custody file's mtime — the moment the
			// job entered custody — not by the envelope's created, which can
			// be days old by the time it is first transmitted. Re-sending a
			// job calls toCustody() again, whose atomic replace refreshes the
			// mtime and restarts the retry clock. Returns the retried
			// envelopes.
			std::vector<Envelope> retryStaleCustody(uint32_t now, uint32_t timeout);

			// True if a replay marker exists in seen/ (§5).
			bool hasSeen(const std::string& marker);

			// Parse inbound envelope bytes and atomically move them into rx/.
			// Used by convergence layers and sneakernet ingest (§4.1, §4.3):
			// the payload must parse, pass integrity verification, and fit
			// the ingest bound (§8), otherwise Rrcp::Error is raised and
			// nothing is written. Duplicate deliveries overwrite in rx/ —
			// replay protection happens at dispatch time against seen/ (§5).
			Envelope receive(const Bytes& data);

			// Create a zero-byte seen/ marker for a committed job. *marker*
			// is the payload sha256 hex digest, or the alternative
			// <src>-<id> form allowed by SPEC.md §5.
			std::string markSeen(const std::string& marker);

			// Delete seen/ markers older than *horizon* (§5 GC). Markers
			// must outlive any plausible retransmission — the longest job
			// TTL plus custody retries — but they otherwise grow without
			// bound. Uses the marker file's mtime; returns the removed names.
			std::vector<std::string> pruneSeen(time_t now, time_t horizon = SEEN_HORIZON_SECONDS);

		private:
			std::string dir(const std::string& name) const;
			std::string stage(const std::string& filename, const Bytes& data);

			FileSystem* _fs;
			std::string _root;
	};

}
