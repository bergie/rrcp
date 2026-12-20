/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * sync-delta packed file batch codec — SPEC.md §6.2 verb 3.
 *
 * A sync-delta payload carries updated files and deletion tombstones in a
 * single rnews-inspired binary/text stream so dozens of small Markdown
 * notes transfer in one Reticulum Resource:
 *
 *     #! rncp-file 1420 path=gear/anchor-watch.md sha256=... mtime=... ver=...
 *     <1420 raw bytes of gear/anchor-watch.md>
 *     #! rncp-del path=old-draft.md mtime=... ver=...
 *
 * Every "#! rncp-file <byte-length>" header declares the exact payload byte
 * length, so the receiver extracts files in a single streaming pass with
 * zero escaping or Base64 overhead, verifying each file's sha256 before
 * handing it to the caller (SPEC.md §8 bounds: a line buffer plus a
 * per-file buffer, nothing more).
 *
 * Header lines are UTF-8; token values containing spaces or quotes are
 * double-quoted with backslash escapes (see Rrcp/Fields.h), so real-world
 * note names round-trip exactly.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#pragma once

#include <cstdint>

#include <map>

#include <string>

#include "../Bytes.h"

namespace Rrcp {

	extern const char* const FILE_DIRECTIVE;  // "rncp-file"
	extern const char* const DEL_DIRECTIVE;   // "rncp-del"

	// Enforce the §8 path traversal guard for share-relative paths.
	//
	// Spaces and non-ASCII characters are legal (quoted/UTF-8 on the wire);
	// absolute paths, traversal segments, empty segments, line-framing
	// characters, and backslashes are not. Backslashes are rejected because
	// Windows filesystems treat them as separators, so "a\\..\\..\\b" would
	// escape the share root there despite passing the '/' checks.
	void validateRelPath(const std::string& path);

	/*
	One parsed sync-delta event.
	*/
	struct DeltaEvent {
		enum class Type { File, Deletion };

		Type type;
		std::string path;
		std::string sha256;  // file events only
		uint32_t mtime;
		std::map<std::string, uint32_t> ver;
		Bytes data;  // file events only
	};

	/*
	Builds a sync-delta stream with exact byte framing.
	*/
	class DeltaWriter {
		public:
			// Append one "#! rncp-file" record; *data* is raw bytes. When
			// *sha256* is empty it is computed over *data*.
			void addFile(
				const std::string& path,
				const Bytes& data,
				uint32_t mtime,
				const std::map<std::string, uint32_t>& ver,
				const std::string& sha256 = ""
			);

			// Append one "#! rncp-del" tombstone record.
			void addDeletion(
				const std::string& path,
				uint32_t mtime,
				const std::map<std::string, uint32_t>& ver
			);

			const Bytes& bytes() const { return _buf; }

		private:
			Bytes _buf;
	};

	/*
	Single-pass streaming reader over a sync-delta stream.

	The cursor consumes the buffer one record at a time — a header line plus
	one file payload at a time, per the §8 embedded bounds. A transport
	(§4.1) can drive the same parser over chunked input later; at this scope
	the stream is the fully buffered payload.
	*/
	class DeltaReader {
		public:
			explicit DeltaReader(const Bytes& stream);

			// Parse the next event, verifying each payload. Returns false at
			// end of stream. Throws Rrcp::Error on malformed framing or a
			// digest mismatch.
			bool next(DeltaEvent& out);

		private:
			const Bytes& _stream;
			size_t _cursor;
	};

}
