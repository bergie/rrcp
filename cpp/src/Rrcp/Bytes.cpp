/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "Bytes.h"

namespace Rrcp {

	bool hexToBytes(const std::string& hex, Bytes& out) {
		if (hex.size() % 2 != 0) {
			return false;
		}
		out.clear();
		out.reserve(hex.size() / 2);
		for (size_t i = 0; i < hex.size(); i += 2) {
			uint8_t value = 0;
			for (int nibble = 0; nibble < 2; nibble++) {
				char ch = hex[i + nibble];
				uint8_t digit;
				if (ch >= '0' && ch <= '9') {
					digit = (uint8_t)(ch - '0');
				} else if (ch >= 'a' && ch <= 'f') {
					digit = (uint8_t)(ch - 'a' + 10);
				} else if (ch >= 'A' && ch <= 'F') {
					digit = (uint8_t)(ch - 'A' + 10);
				} else {
					return false;
				}
				value = (uint8_t)((value << 4) | digit);
			}
			out.push_back(value);
		}
		return true;
	}

	std::string bytesToHex(const Bytes& data) {
		static const char digits[] = "0123456789abcdef";
		std::string hex;
		hex.reserve(data.size() * 2);
		for (uint8_t byte : data) {
			hex.push_back(digits[byte >> 4]);
			hex.push_back(digits[byte & 0x0f]);
		}
		return hex;
	}

	bool isPrintableAscii(const std::string& text) {
		for (char ch : text) {
			if (ch < 0x20 || ch > 0x7e) {
				return false;
			}
		}
		return true;
	}

}
