/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * In-tree SHA-256 (FIPS 180-4), used by the §3 envelope integrity field and
 * the §6.2 sync-delta per-file digests. No heap allocation; the same
 * context-based API works for both one-shot and streaming digests.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#pragma once

#include <stdint.h>

#include <cstddef>

#include "Bytes.h"

namespace Rrcp {

	// SHA-256 digest size in bytes.
	constexpr size_t SHA256_DIGEST_SIZE = 32;

	/*
	Incremental SHA-256 context. Feed arbitrary-length chunks with update(),
	finish the digest with finish(). Reusable after reset().
	*/
	class Sha256 {
		public:
			Sha256() { reset(); }

			void reset();
			void update(const uint8_t* data, size_t length);
			void update(const Bytes& data) { update(data.data(), data.size()); }

			// Writes the 32-byte digest and resets the context.
			void finish(uint8_t out[SHA256_DIGEST_SIZE]);

		private:
			void compress(const uint8_t* block);

			uint32_t _state[8];
			uint64_t _bit_count;
			uint8_t _buffer[64];
			size_t _buffer_length;
	};

	// One-shot digest of a byte range.
	Bytes sha256(const uint8_t* data, size_t length);
	Bytes sha256(const Bytes& data);

	// Lowercase hex digest (64 characters), the wire form of §3.1 sha256.
	std::string sha256_hex(const uint8_t* data, size_t length);
	std::string sha256_hex(const Bytes& data);

}
