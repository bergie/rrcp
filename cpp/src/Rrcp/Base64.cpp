/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "Base64.h"

#include "Error.h"

namespace Rrcp {

	namespace {

		const char ALPHABET[] =
			"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

		int valueOf(char ch) {
			if (ch >= 'A' && ch <= 'Z') {
				return ch - 'A';
			}
			if (ch >= 'a' && ch <= 'z') {
				return ch - 'a' + 26;
			}
			if (ch >= '0' && ch <= '9') {
				return ch - '0' + 52;
			}
			if (ch == '-') {
				return 62;
			}
			if (ch == '_') {
				return 63;
			}
			return -1;
		}

	}

	std::string base64urlEncode(const Bytes& data) {
		std::string out;
		out.reserve((data.size() + 2) / 3 * 4);
		size_t i = 0;
		while (i + 3 <= data.size()) {
			uint32_t triple = (uint32_t(data[i]) << 16) | (uint32_t(data[i + 1]) << 8) | data[i + 2];
			out += ALPHABET[(triple >> 18) & 0x3f];
			out += ALPHABET[(triple >> 12) & 0x3f];
			out += ALPHABET[(triple >> 6) & 0x3f];
			out += ALPHABET[triple & 0x3f];
			i += 3;
		}
		size_t rest = data.size() - i;
		if (rest == 1) {
			uint32_t byte = data[i];
			out += ALPHABET[(byte >> 2) & 0x3f];
			out += ALPHABET[(byte << 4) & 0x3f];
			out += "==";
		} else if (rest == 2) {
			uint32_t pair = (uint32_t(data[i]) << 8) | data[i + 1];
			out += ALPHABET[(pair >> 10) & 0x3f];
			out += ALPHABET[(pair >> 4) & 0x3f];
			out += ALPHABET[(pair << 2) & 0x3f];
			out += "=";
		}
		return out;
	}

	Bytes base64urlDecode(const std::string& text) {
		// strip padding and surrounding whitespace
		size_t start = 0;
		while (start < text.size() && (text[start] == '\n' || text[start] == '\r' ||
		                               text[start] == ' ' || text[start] == '\t')) {
			start++;
		}
		size_t end = text.size();
		while (end > start && (text[end - 1] == '=' || text[end - 1] == '\n' ||
		                   text[end - 1] == '\r' || text[end - 1] == ' ' || text[end - 1] == '\t')) {
			end--;
		}
		Bytes out;
		out.reserve((end - start) / 4 * 3 + 2);
		uint32_t buffer = 0;
		int bits = 0;
		for (size_t i = start; i < end; i++) {
			int value = valueOf(text[i]);
			if (value < 0) {
				throw Error("invalid base64url character");
			}
			buffer = (buffer << 6) | (uint32_t)value;
			bits += 6;
			if (bits >= 8) {
				bits -= 8;
				out.push_back((uint8_t)((buffer >> bits) & 0xff));
			}
		}
		// reject impossible leftovers (1 leftover sextet, or > 1 byte in a
		// 2-sextet group etc.) the same way strict decoders do
		if (bits >= 6) {
			throw Error("truncated base64url input");
		}
		return out;
	}

}
