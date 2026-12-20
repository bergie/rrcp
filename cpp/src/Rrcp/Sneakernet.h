/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Sneakernet convergence layer — SPEC.md §4.3.
 *
 * Removable media (USB stick, microSD) as a bearer: a courier carries
 * envelopes between nodes that share no network at all. The media is
 * dumb — plain files, no daemon, no Reticulum — and every RRCP
 * implementation must be able to ingest a stick written by any other,
 * so the layout is part of the interchange format:
 *
 *     <mount>/rrcp/
 *     ├── in/          # envelopes addressed to nodes down-route
 *     ├── tmp/         # staging for atomic rename() onto in/
 *     └── delivered/   # zero-byte ingest ledger (envelope sha256 markers)
 *
 * A mount operation runs in two phases:
 *
 * **Unload** consumes every ``in/`` envelope addressed to one of this
 * node's destination hashes into ``rx/`` (verifying sha256 and the §8
 * ingest bound), marks ``delivered/`` so the stick never re-offers it,
 * and deletes expired envelopes and junk; envelopes addressed elsewhere
 * stay for later hops on a multi-drop route. The §5 dispatcher then
 * runs with ``bearer=sneakernet`` — a self-attested physical-media
 * bearer, so the Dacar ``cap`` token is the entire security model.
 *
 * **Load** drains eligible ``tx/`` jobs onto ``in/``: grade within the
 * bearer policy, not expired before courier ETA, not already in the
 * receiver's ``delivered/`` ledger, within the media budget. Custody-
 * flagged jobs move to ``custody/`` until the CCS returns on a later
 * trip; unflagged jobs are consumed like on any other bearer.
 *
 * Authorization uses the envelope ``src`` (the dispatcher falls back to
 * it on self-attested bearers), so a stick-addressed job should carry
 * ``dst=<peer identity hash>`` — the hash a peer knows offline — while
 * reply jobs from the dispatcher are automatically addressed back to
 * the triggering job's ``src``.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#pragma once

#include "Dispatcher.h"
#include "Spool.h"

namespace Rrcp {

	// Ingest-ledger markers are 64-hex sha256 digests of the carried bytes.
	bool isValidLedgerMarker(const std::string& digest);

	// Envelopes on *mount* awaiting ingest by their addressed node.
	std::string sneakernetInDir(const std::string& mount);

	// Crash-safe staging for loads onto *mount* (rename() target).
	std::string sneakernetStagingDir(const std::string& mount);

	// Ingest ledger: ``delivered/<sha256-of-carried-bytes>`` markers.
	std::string sneakernetLedgerDir(const std::string& mount);

	// True when the ingest ledger holds a marker for *digest*. Throws
	// Rrcp::Error on a malformed marker.
	bool ledgerHas(FileSystem& fs, const std::string& mount, const std::string& digest);

	// Record a carried-bytes digest in the ingest ledger. Throws
	// Rrcp::Error on a malformed marker.
	void ledgerMark(FileSystem& fs, const std::string& mount, const std::string& digest);

	// GC ledger markers older than the *horizon*, mirroring ``seen/`` GC.
	// Returns the removed marker names.
	std::vector<std::string> ledgerPrune(
		FileSystem& fs, const std::string& mount, int64_t now,
		time_t horizon = SEEN_HORIZON_SECONDS
	);

	// Outcome of one unload phase (media → spool → §5 pipeline).
	struct UnloadResult {
		std::vector<std::string> ingested;  // job ids ingested and dispatched
		std::vector<std::string> carried;   // ids addressed to other nodes, left for later hops
		size_t junk = 0;      // unparseable/oversized/undigestable files consumed un-read
		size_t expired = 0;   // expired envelopes deleted from the media (§3.1)
		std::vector<Receipt> receipts;  // from the dispatcher run (bearer=sneakernet)
	};

	// Outcome of one load phase (tx/ → media).
	struct LoadResult {
		std::vector<std::string> loaded;   // job ids copied onto the media
		std::vector<std::string> custody;  // ids moved to ``custody/`` awaiting the return CCS
		size_t skippedLedger = 0;
		size_t skippedGrade = 0;
		size_t skippedEta = 0;
		size_t skippedBudget = 0;
		size_t expired = 0;  // expired envelopes deleted from tx/ and the media (§3.1)
	};

	// The sneakernet CLA over one removable-media mount point.
	//
	// *spool* and *dispatcher* are the local node (dispatcher optional
	// for pure relay usage). *self_hashes* lists this node's addressable
	// destination hashes as hex (identity hash plus the
	// ``rrcp.transport`` destination in the daemon wiring). *max_grade*
	// and *max_bytes* are the §4.1 link-policy tuple for this bearer; a
	// stick is the ultimate bulk bearer, so the defaults accept
	// everything. *now* of -1 means wall clock.
	class Exchange {
		public:
			Exchange(
				Spool& spool,
				Dispatcher* dispatcher,
				const std::vector<std::string>& selfHashes,
				const std::string& maxGrade = "z",
				int64_t maxBytes = -1,
				int64_t now = -1
			);

			// One courier visit: unload return traffic, then load outbound.
			std::pair<UnloadResult, LoadResult> sync(const std::string& mount, uint32_t etaSeconds = 0);

			// Ingest the media's envelopes addressed to this node (§4.3).
			UnloadResult unload(const std::string& mount);

			// Drain eligible ``tx/`` jobs onto the media (§4.1 policy tuple).
			// *eta_seconds* is the expected courier travel time: a job that
			// expires before it could reach its recipient is not loaded,
			// so a slow trip never delivers dead letters.
			LoadResult load(const std::string& mount, uint32_t etaSeconds = 0);

		private:
			size_t gcMedia(const std::string& mount, uint32_t now);

			Spool* _spool;
			Dispatcher* _dispatcher;
			std::set<std::string> _selfHashes;
			std::string _maxGrade;
			int64_t _maxBytes;
			int64_t _now;
			FileSystem* _fs;
	};

}
