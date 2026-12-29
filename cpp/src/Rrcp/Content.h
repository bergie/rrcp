/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Content-sync receiver — profiles/content-sync.md §4.1.
 *
 * Canonical implementation: python/rrcp/content.py. Parses
 * ``#!``-delimited batch streams (the file-sync §6.2 convention) and
 * applies slot, event, item, and article records into a client-side
 * content store. The store is plain text under the content root,
 * mirroring the gateway's §1 layout: clients never mount the gateway's
 * store — they materialize received records here. All filesystem
 * access goes through the FileSystem seam (Fs.h), so the store runs on
 * the embedded tier unchanged.
 *
 * Structural-only interpretation (§6): the receiver parses block
 * headers and the minimal ndb fields it needs (``rev=``, ``cursor=``);
 * record payloads are stored verbatim. Rendered views are the client
 * host's job.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#pragma once

#include <functional>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include "Bytes.h"
#include "Error.h"
#include "Fs.h"

namespace Rrcp {

	// The batch stream violates the §4.1 framing.
	class BatchParseError : public Error {
		public:
			explicit BatchParseError(const std::string& message) : Error(message) {}
	};

	// One ``#!``-delimited record from a batch stream.
	struct BatchBlock {
		std::string kind;
		// the header's key=value pairs
		std::map<std::string, std::string> fields;
		// the record's raw bytes
		Bytes payload;
		// the header's sha256 field, or "" when absent
		std::string sha256;
	};

	// One parsed batch: the record blocks plus the trailing ``refs=``
	// reference manifest as (slot, url_hash) pairs (§3.4).
	struct Batch {
		std::vector<BatchBlock> blocks;
		std::vector<std::pair<std::string, std::string>> refs;
	};

	// Parse a batch stream. Throws BatchParseError on framing violations
	// or a per-block sha256 mismatch; a truncated or hash-mismatched
	// block rejects the whole batch.
	Batch parseBatch(const Bytes& payload);

	// Per-block application outcomes: applied (stored), stale (an older
	// revision/cursor than what the store already holds), invalid (a
	// malformed record — dropped alone per the Dacar §11.2.4 batch
	// precedent, but counted separately from stale in the stats).
	constexpr const char* APPLY_APPLIED = "applied";
	constexpr const char* APPLY_STALE = "stale";
	constexpr const char* APPLY_INVALID = "invalid";

	// Client-side materialized content store (profiles/content-sync.md §1).
	// Layout under root: slots/ (replace), events/ (ttl), items/<slot>/
	// (append), web/<url_hash>/ (the article pool), and state/ (cursors,
	// refs). *now* of -1 means wall clock.
	class ContentStore {
		public:
			struct Stats {
				int slots = 0;
				int events = 0;
				int items = 0;
				int articles = 0;
				int stale = 0;
				int invalid = 0;
				int refs = 0;
			};

			ContentStore(FileSystem* fs, const std::string& root, int64_t now = -1);

			// Apply one batch; returns the applied/stale/invalid counts and
			// the reconciled reference-pair count.
			Stats applyBatch(const Bytes& payload);

			const std::string& root() const { return _root; }

		private:
			// Replace-class: store only when the revision is strictly newer.
			const char* applySlot(const BatchBlock& block);
			// Ttl-class: one file per canonical event id; overwrite on update.
			const char* applyEvent(const BatchBlock& block);
			// Append-class: dedup by the slot's monotonic cursor.
			const char* applyItem(const BatchBlock& block);
			// Replace-class pool object: store only when the revision is newer.
			const char* applyArticle(const BatchBlock& block);
			// Record the batch's retained pool references (§3.4): a plain TSV
			// of slot<TAB>url_hash pairs, rewritten wholesale per batch — the
			// client-side GC's reconciliation input.
			void reconcileRefs(const std::vector<std::pair<std::string, std::string>>& refs);

			uint32_t timeOf() const;

			FileSystem* _fs;
			std::string _root;
			int64_t _now;
	};

	// The kind→collection mapping for content-fetch
	// (profiles/content-sync.md §4.3): the collection names which
	// hub-owned object set fulfills the job.
	const char* kindCollection(const std::string& kind);

	// Hostname resolver seam for the SSRF guard (injectable for tests):
	// returns the resolved addresses for *host*. nullptr resolves through
	// the platform resolver.
	using UrlResolver = std::function<std::vector<std::string>(const std::string&)>;

	// The content-sync §6 SSRF guard, receiver-side mandatory for fetches.
	// Refuses non-``http(s)``/``gemini`` schemes and any host resolving
	// into loopback, link-local, RFC 1918, ULA, multicast, unspecified, or
	// broadcast ranges. *resolve* overrides the platform resolver (tests).
	// The resolved addresses are a policy check, not a pinned connection
	// target — the actual fetch runs out-of-process in the reader
	// pipeline, whose own guard is the rebinding backstop. Throws Error
	// with a ``url-unsafe:``-prefixed reason on refusal.
	void ssrfCheckUrl(const std::string& url, const UrlResolver& resolve = nullptr);

	// True when *address* falls into a refused range (§6): IPv4 loopback,
	// link-local, RFC 1918, multicast, unspecified, reserved, broadcast;
	// IPv6 loopback, link-local fe80::/10, ULA fc00::/7, multicast
	// ff00::/8, unspecified; and IPv4-mapped IPv6. Exposed for tests.
	bool refusedAddress(const std::string& address);

	// Strict whole-string dotted-quad IPv4 parse into four octets. Hand
	// rolled so the engine imports no scanf family (bare platforms such
	// as SolarOS export none). Exposed for tests.
	bool parseDottedQuad(const std::string& address, int (&octets)[4]);

	// Write one ``reader/fetch`` job file into the gateway's inbox. The
	// gateway's documented format: headers, a blank line, the body
	// fields, then ``--end--``. The file name is an eight-digit sequence
	// with the ``.msg`` suffix (continued from the inbox's existing
	// entries). Returns the written path.
	std::string writeFetchJob(
		FileSystem* fs,
		const std::string& inbox,
		const std::string& url,
		const std::string& kind,
		const std::string& jobId = ""
	);

}
