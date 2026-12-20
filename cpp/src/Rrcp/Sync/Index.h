/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Share index and version vectors — SPEC.md §6.1.
 *
 * Each synced share maintains a plain-text ndb index
 * (state/sync-<share>.ndb) with a header block, a blank line, and per-file
 * lines sorted lexicographically by relative path.
 *
 * Version vectors (ver) are comma-separated <node>:<counter> pairs
 * tracking causal edit history per file. Deleted files stay in the index
 * as tombstones (deleted=1) for the deletion horizon so offline nodes
 * propagate deletions reliably before garbage collection.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#pragma once

#include <cstdint>

#include <map>

#include <string>

#include "../Bytes.h"

namespace Rrcp {

	// 42 days (SPEC.md §6.1): tombstones and seen/ markers share this horizon.
	constexpr uint32_t DELETION_HORIZON_SECONDS = 3628800;

	// Tombstones carry the empty-string digest: the file content is gone,
	// but the line format stays uniform.
	extern const char* const EMPTY_SHA256;

	// Default outbound/inbound ignore patterns (§6.1 host coexistence).
	extern const char* const DEFAULT_IGNORE[];
	extern const size_t DEFAULT_IGNORE_COUNT;

	// True for a Dacar object label / version-vector node name:
	// alphanumeric first character, then [0-9A-Za-z_-].
	bool isValidNodeName(const std::string& name);

	// Parse "tdeck:12,lilleoe:8" into a vector. Throws Rrcp::Error on a
	// malformed entry.
	std::map<std::string, uint32_t> parseVer(const std::string& value);

	// Serialize a version vector, node names sorted for stability.
	std::string formatVer(const std::map<std::string, uint32_t>& vector);

	// Version vector comparison outcomes (SPEC.md §6.2 three-way verdict).
	enum class Verdict {
		EQUAL,
		NEWER,  // a is strictly newer than b
		OLDER,  // a is strictly older than b
		CONFLICT,  // incomparable (concurrent modification)
	};

	// Compare two version vectors per SPEC.md §6.2's three-way verdict.
	Verdict compareVectors(
		const std::map<std::string, uint32_t>& a, const std::map<std::string, uint32_t>& b
	);

	// Enforce the §8 share-path guard for index entries. Throws Rrcp::Error
	// on absolute paths, ".." segments, or backslash/newline/NUL characters.
	void validateSharePath(const std::string& path);

	// True when every character is a lowercase hex digit and the length
	// matches *length*.
	bool isLowerHex(const std::string& text, size_t length);

	/*
	One "path=..." line of the share index.
	*/
	class FileEntry {
		public:
			std::string path;
			std::string sha256;
			uint32_t mtime;
			uint32_t size;
			std::map<std::string, uint32_t> ver;
			bool deleted;

			FileEntry();
			FileEntry(
				std::string entry_path,
				std::string entry_sha256,
				uint32_t entry_mtime,
				uint32_t entry_size,
				std::map<std::string, uint32_t> entry_ver,
				bool entry_deleted = false
			);

			// Parse one index entry line. Throws Rrcp::Error on malformed
			// fields or unsafe paths.
			static FileEntry fromLine(const std::string& line);

			std::string toLine() const;

			// Three-way verdict against another entry's version vector.
			Verdict compare(const FileEntry& other) const;
	};

	/*
	A parsed share index: header block plus sorted per-file entries.
	*/
	class SyncIndex {
		public:
			std::string share;
			std::string root;
			std::string node;
			uint32_t seq;
			uint32_t max_file_bytes;
			std::vector<std::string> ignore;
			std::map<std::string, FileEntry> entries;

			SyncIndex(
				std::string index_share,
				std::string index_root,
				std::string index_node,
				uint32_t index_seq = 0,
				uint32_t index_max_file_bytes = 65536,
				std::vector<std::string> index_ignore = {},
				std::map<std::string, FileEntry> index_entries = {}
			);

			// Parse an ndb share index. Throws Rrcp::Error on malformed
			// headers, duplicate paths, or unsafe entries.
			static SyncIndex parse(const std::string& text);
			static SyncIndex parse(const Bytes& data);

			// The ndb text; entries serialize sorted lexicographically.
			std::string serialize() const;

			uint32_t bumpSeq();

			// Record a local edit: bump this node's counter for *path*.
			// Creates or replaces the entry; a tombstone keeps the previous
			// version vector and increments it so deletions propagate (§6.1).
			FileEntry bumpEntry(
				const std::string& path,
				const std::string& sha256 = "",
				uint32_t mtime = 0,
				uint32_t size = 0,
				bool deleted = false
			);

			// Drop tombstones older than the deletion horizon (§6.1 GC).
			// Returns the removed paths.
			std::vector<std::string> pruneTombstones(uint32_t now, uint32_t horizon = DELETION_HORIZON_SECONDS);
	};

}
