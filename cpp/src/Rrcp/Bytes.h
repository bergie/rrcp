/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Byte-buffer alias used across the wire codecs (§3, §6.1, §6.2).
 * A plain std::vector<uint8_t> keeps the core layer free of any
 * Reticulum library dependency; the transport phase (§4.1) adapts
 * RNS::Bytes onto this boundary.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#pragma once

#include <stdint.h>

#include <string>
#include <vector>

namespace Rrcp {

	using Bytes = std::vector<uint8_t>;

	// Decode a lowercase (or uppercase) hex string; returns false on any
	// non-hex or odd-length input.
	bool hexToBytes(const std::string& hex, Bytes& out);

	// Encode bytes as lowercase hex.
	std::string bytesToHex(const Bytes& data);

	// True when every character is printable ASCII (0x20–0x7e).
	bool isPrintableAscii(const std::string& text);

}
