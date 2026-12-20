/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Sync protocol verbs — SPEC.md §6.2.
 *
 * The engine is the local half of folder sync for one share:
 *
 * - **sync-manifest** — compare a remote manifest against the local
 *   index, yielding a pull list (remote strictly newer), an outbound
 *   delta batch (local strictly newer), and conflicts (incomparable
 *   version vectors).
 * - **sync-pull** — build a delta reply containing the requested paths.
 * - **sync-delta** — apply an inbound delta with atomic staging and
 *   conflict preservation: when a newer version arrives while local
 *   edits exist, the loser is preserved as
 *   ``<stem>.sync-conflict-<YYYYMMDD>-<HHMMSS>-<node>.<ext>``.
 *
 * Deletion tombstones apply when they are strictly newer than the local
 * entry; stale or incomparable tombstones are ignored so content is
 * never destroyed by a divergent deletion.
 *
 * Receiving is not an edit: applying an inbound delta adopts the
 * incoming version vector verbatim and never bumps the local node's
 * counter.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#pragma once

#include <map>

#include "../Fs.h"
#include "Delta.h"
#include "Index.h"
#include "Scanner.h"

namespace Rrcp {

	// The engine's staging directory inside the share root (§6.1).
	extern const char* const STAGING_DIR;

	// Syncthing-compatible conflict filename (§6.2 verb 1):
	// <stem>.sync-conflict-<YYYYMMDD>-<HHMMSS>-<node><ext>
	std::string conflictName(const std::string& path, const std::string& node, uint32_t now);

	// Serialize index entries into a sync-manifest payload (sorted lines).
	Bytes buildManifest(const std::vector<FileEntry>& entries);

	// Parse a sync-manifest payload into FileEntry values. Throws
	// Rrcp::Error on a malformed line.
	std::vector<FileEntry> parseManifest(const Bytes& payload);

	// Outcome of comparing a remote manifest against the local index.
	struct ManifestDecision {
		std::vector<std::string> pull;  // paths to request via sync-pull
		Bytes delta;  // bytes of an outbound sync-delta (local newer)
		std::vector<std::string> conflicts;  // paths with incomparable version vectors
	};

	// Outcome of applying one inbound sync-delta.
	struct ApplyResult {
		std::vector<std::string> written;  // paths written (or version-adopted)
		std::vector<std::string> deleted;  // paths tombstoned by a strictly newer deletion
		std::vector<std::pair<std::string, std::string>> conflicts;  // (path, preserved) pairs
		std::vector<std::string> rejected;  // paths where the local version is newer
	};

	// Local sync state machine for one share.
	class SyncEngine {
		public:
			// *now* of -1 means wall clock. When *persist_path* is set,
			// the index is atomically re-written there after every
			// mutating pass (scan, apply), so restarts resume from §6.1
			// state.
			SyncEngine(
				SyncIndex& index,
				const std::string& root,
				FileSystem* fs,
				int64_t now = -1,
				const std::string& persistPath = ""
			);

			SyncIndex& index() { return _index; }
			const std::string& root() const { return _root; }
			const std::string& persistPath() const { return _persistPath; }

			// Run the share scanner and return its ScanResult.
			ScanResult scan();

			// Atomically write the index to persist_path, when configured.
			void persist();

			// -- sync-manifest (verb 1) ------------------------------------

			// The sync-manifest payload: this node's sorted index lines.
			Bytes manifestPayload();

			// Compare a remote manifest and decide pulls, pushes, conflicts.
			ManifestDecision receiveManifest(const Bytes& payload);

			// Build a sync-delta carrying the given (e.g. scan-changed) entries.
			Bytes buildPushDelta(const std::vector<FileEntry>& entries);

			// -- sync-pull (verb 2) ------------------------------------------

			// Build the sync-delta reply containing the requested paths.
			Bytes buildPullDelta(const std::vector<std::string>& paths);

			// -- sync-delta (verb 3) ------------------------------------------

			// Apply an inbound sync-delta atomically (§6.1 writer rules).
			ApplyResult applyDelta(const Bytes& payload);

		private:
			void stagePush(DeltaWriter& writer, const FileEntry& local);
			void applyFile(const DeltaEvent& event, ApplyResult& result);
			void applyDeletion(const DeltaEvent& event, ApplyResult& result);
			std::string preserveLoser(const std::string& full, const std::string& path);

			// §8 symlink containment: a write or delete target's parent
			// chain must resolve inside the share root — a symlinked
			// directory component would otherwise redirect an inbound
			// delta (or tombstone) anywhere on the host. The final
			// component is safe: rename()/remove() operate on the link
			// itself, never through it.
			void ensureParentWithinRoot(const std::string& full);

			// Stage to <root>/.rrcp-tmp/<id> then rename() (§6.1).
			void atomicWrite(const std::string& full, const Bytes& data);

			uint32_t timeNow() const;

			SyncIndex& _index;
			std::string _root;
			FileSystem* _fs;
			int64_t _now;
			std::string _persistPath;
	};

}
