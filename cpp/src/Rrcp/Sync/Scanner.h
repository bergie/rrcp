/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Share scanner — SPEC.md §6.1.
 *
 * Walks a share's local root, hashes files, and updates the share index.
 * Outbound scanners MUST ignore Syncthing coexistence paths
 * (``.syncthing.*.tmp``, ``.stfolder``, ``.stversions``) and the RRCP
 * staging directory (``.rrcp-tmp``) in addition to the index's
 * configured ``ignore=`` patterns. Files larger than ``max_file_bytes``
 * are skipped, not versioned. Only content changes (SHA-256 or size)
 * bump version vectors; unchanged files are left alone so re-scanning
 * is idempotent.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#pragma once

#include <set>

#include "../Fs.h"
#include "Index.h"

namespace Rrcp {

	// Patterns never synced, matching basenames or relative paths (§6.1).
	extern const char* const MANDATORY_IGNORE[];
	extern const size_t MANDATORY_IGNORE_COUNT;

	// Return True if *relpath* matches the mandatory or configured
	// patterns (fnmatch-style: '*' any run, '?' one character).
	bool isIgnored(const std::string& relpath, const std::vector<std::string>& patterns);

	// Return the SHA-256 hex digest of the file at *path*.
	std::string hashFile(FileSystem& fs, const std::string& path);

	// Outcome of one scanner pass over a share root.
	struct ScanResult {
		std::vector<FileEntry> changed;  // entries whose version vector was bumped
		std::vector<std::string> skipped;  // paths excluded (too large)
	};

	// Walks *root* against *index*; mutates the index in place.
	class ShareScanner {
		public:
			// *now* of -1 means wall clock.
			ShareScanner(SyncIndex& index, const std::string& root, FileSystem* fs, int64_t now = -1);

			ScanResult scan();

		private:
			void walk(
				const std::string& relDir,
				std::set<std::string>& seen,
				std::vector<FileEntry>& changed,
				std::vector<std::string>& skipped
			);

			uint32_t timeNow() const;

			SyncIndex* _index;
			std::string _root;
			FileSystem* _fs;
			int64_t _now;
	};

}
