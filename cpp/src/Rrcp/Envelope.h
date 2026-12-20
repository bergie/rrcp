/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Envelope wire format for .rrcp bundle files — SPEC.md §3.
 *
 * An envelope is an ASCII ndb-style header block, a blank line ("\n\n"),
 * and an optional binary payload body. Reticulum Link and Resource transport
 * provide encryption and integrity over active links, so the header stays
 * inspectable at rest while the cap field carries the cryptographic
 * provenance token.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#pragma once

#include <map>

#include <cstdint>

#include "Bytes.h"

namespace Rrcp {

	// Wire protocol version (SPEC.md §3.1 v).
	constexpr int PROTOCOL_VERSION = 1;

	// Upper bound on ingestible envelope size (header + payload). This is a
	// hostile-input guard, not the bearer's max_bytes policy (§4.1).
	constexpr size_t MAX_ENVELOPE_BYTES = 16 * 1024 * 1024;

	// Known header fields in canonical serialization order (SPEC.md §3.1).
	extern const char* const FIELD_ORDER[];
	extern const size_t FIELD_ORDER_COUNT;

	// Fields every envelope must carry. sha256 is required only when the
	// payload is non-empty (SPEC.md §3.1).
	extern const char* const REQUIRED_FIELDS[];
	extern const size_t REQUIRED_FIELDS_COUNT;

	// DTN flags (SPEC.md §3.1 flags).
	bool isKnownFlag(const std::string& flag);

	// Field validator mirroring the Python-side parse-time checks; throws
	// Rrcp::Error with the canonical Python error text.
	void validateHeaderField(const std::string& key, const std::string& value);

	/*
	A parsed or to-be-serialized RRCP job envelope.

	`fields` holds the known header fields, `extras` any unknown key=value
	pairs (preserved verbatim, in order, for forward compatibility), and
	`payload` the binary body after the blank separator line.
	*/
	class Envelope {
		public:
			std::map<std::string, std::string> fields;
			std::vector<std::pair<std::string, std::string>> extras;
			Bytes payload;

			Envelope() = default;
			Envelope(std::map<std::string, std::string> envelope_fields, Bytes envelope_payload);

			const std::string& id() const { return fields.at("id"); }
			const std::string& grade() const { return fields.at("grade"); }
			const std::string& cmd() const { return fields.at("cmd"); }

			uint32_t created() const;
			uint32_t ttl() const;

			// The §3.1 flags, comma-split; empty when the field is absent.
			std::vector<std::string> flags() const;
			bool hasFlag(const std::string& flag) const;

			// True once *now* is past created + ttl (SPEC.md §3.1).
			bool expired(uint32_t now) const;

			// Spool filename per the §2.1 convention:
			// <grade>-<unix_ts_hex8>-<id8>.rrcp
			std::string filename() const;

			// The payload digest as lowercase hex, empty for a 0-byte payload.
			std::string sha256Hex() const;

			// The full wire representation (header, blank line, payload).
			// Throws Rrcp::Error on non-serializable field values.
			Bytes serialize() const;
	};

	/*
	Parse an .rrcp envelope, verifying payload integrity.

	Throws Rrcp::Error on malformed headers, missing required fields, or a
	sha256 digest that does not match the payload.
	*/
	Envelope parseEnvelope(const Bytes& data);
	Envelope parseEnvelope(const uint8_t* data, size_t length);

}
