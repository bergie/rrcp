/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "Envelope.h"

#include <cstdio>

#include "Error.h"
#include "Grades.h"
#include "Sha256.h"

namespace Rrcp {

	const char* const FIELD_ORDER[] = {
		"v", "id", "grade", "src", "dst", "via", "created", "ttl",
		"flags", "cmd", "args", "sha256", "cap",
	};
	const size_t FIELD_ORDER_COUNT = sizeof(FIELD_ORDER) / sizeof(FIELD_ORDER[0]);

	const char* const REQUIRED_FIELDS[] = {
		"v", "id", "grade", "src", "dst", "created", "ttl", "cmd", "cap",
	};
	const size_t REQUIRED_FIELDS_COUNT =
		sizeof(REQUIRED_FIELDS) / sizeof(REQUIRED_FIELDS[0]);

	bool isKnownFlag(const std::string& flag) {
		return flag == "custody" || flag == "report-deliv" || flag == "report-del";
	}

	namespace {

		bool isLowerHex(const std::string& text, size_t length) {
			if (text.size() != length) {
				return false;
			}
			for (char ch : text) {
				if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) {
					return false;
				}
			}
			return true;
		}

		bool isUnsigned(const std::string& text) {
			if (text.empty()) {
				return false;
			}
			for (char ch : text) {
				if (ch < '0' || ch > '9') {
					return false;
				}
			}
			return true;
		}

		// Command names are lowercase hyphenated tokens (sync-delta,
		// rss-fetch, rrcp-ccs) starting with a letter or digit.
		bool isValidCmd(const std::string& cmd) {
			if (cmd.empty()) {
				return false;
			}
			char first = cmd[0];
			if (!((first >= '0' && first <= '9') || (first >= 'a' && first <= 'z'))) {
				return false;
			}
			for (char ch : cmd) {
				if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z') || ch == '-')) {
					return false;
				}
			}
			return true;
		}

		uint32_t parseUint32(const std::string& text) {
			uint64_t value = 0;
			for (char ch : text) {
				value = value * 10 + (uint64_t)(ch - '0');
				if (value > 0xFFFFFFFFull) {
					throw Error("created exceeds the 8-hex-char range: '" + text + "'");
				}
			}
			return (uint32_t)value;
		}

		const std::string* findField(
			const std::map<std::string, std::string>& fields, const char* key
		) {
			auto it = fields.find(key);
			return it == fields.end() ? nullptr : &it->second;
		}

	}

	void validateHeaderField(const std::string& key, const std::string& value) {
		if (!isPrintableAscii(value)) {
			throw Error("header field " + key + " must be printable ASCII");
		}
	}

	Envelope::Envelope(std::map<std::string, std::string> envelope_fields, Bytes envelope_payload)
		: fields(std::move(envelope_fields)), payload(std::move(envelope_payload)) {}

	uint32_t Envelope::created() const {
		return parseUint32(fields.at("created"));
	}

	uint32_t Envelope::ttl() const {
		return parseUint32(fields.at("ttl"));
	}

	std::vector<std::string> Envelope::flags() const {
		std::vector<std::string> out;
		const std::string* raw = findField(fields, "flags");
		if (raw == nullptr || raw->empty()) {
			return out;
		}
		size_t start = 0;
		while (start <= raw->size()) {
			size_t comma = raw->find(',', start);
			if (comma == std::string::npos) {
				if (start < raw->size()) {
					out.push_back(raw->substr(start));
				}
				break;
			}
			if (comma > start) {
				out.push_back(raw->substr(start, comma - start));
			}
			start = comma + 1;
		}
		return out;
	}

	bool Envelope::hasFlag(const std::string& flag) const {
		for (const std::string& carried : flags()) {
			if (carried == flag) {
				return true;
			}
		}
		return false;
	}

	bool Envelope::expired(uint32_t now) const {
		// Python compares now > created + ttl with unbounded ints; stay in
		// uint64 so a huge ttl cannot wrap.
		uint64_t deadline = (uint64_t)created() + (uint64_t)ttl();
		return (uint64_t)now > deadline;
	}

	std::string Envelope::filename() const {
		char stamp[16];
		std::snprintf(stamp, sizeof(stamp), "%08x", (unsigned)created());
		return grade() + "-" + stamp + "-" + id() + ".rrcp";
	}

	std::string Envelope::sha256Hex() const {
		if (payload.empty()) {
			return "";
		}
		return sha256_hex(payload);
	}

	Bytes Envelope::serialize() const {
		// Merge known fields, extras (verbatim), and the computed sha256.
		std::vector<std::pair<std::string, std::string>> merged(
			fields.begin(), fields.end()
		);
		for (const auto& extra : extras) {
			validateHeaderField(extra.first, extra.second);
			bool replaced = false;
			for (auto& entry : merged) {
				if (entry.first == extra.first) {
					entry.second = extra.second;
					replaced = true;
					break;
				}
			}
			if (!replaced) {
				merged.push_back(extra);
			}
		}

		std::string digest = sha256Hex();
		{
			bool replaced = false;
			for (auto& entry : merged) {
				if (entry.first == "sha256") {
					entry.second = digest;
					replaced = true;
					break;
				}
			}
			if (!replaced && !digest.empty()) {
				merged.emplace_back("sha256", digest);
			}
		}

		// Emit known fields in canonical order first, then any remaining
		// extras in their preserved order.
		std::vector<std::pair<std::string, std::string>> ordered;
		for (size_t i = 0; i < FIELD_ORDER_COUNT; i++) {
			for (auto& entry : merged) {
				if (entry.first == FIELD_ORDER[i]) {
					if (entry.first == "sha256" && entry.second.empty()) {
						continue;
					}
					validateHeaderField(entry.first, entry.second);
					ordered.push_back(entry);
				}
			}
		}
		for (auto& entry : merged) {
			bool known = false;
			for (size_t i = 0; i < FIELD_ORDER_COUNT; i++) {
				if (entry.first == FIELD_ORDER[i]) {
					known = true;
					break;
				}
			}
			if (known || (entry.first == "sha256" && entry.second.empty())) {
				continue;
			}
			ordered.push_back(entry);
		}

		std::string header;
		for (size_t i = 0; i < ordered.size(); i++) {
			if (i > 0) {
				header.push_back('\n');
			}
			header += ordered[i].first;
			header.push_back('=');
			header += ordered[i].second;
		}

		Bytes out;
		out.reserve(header.size() + 2 + payload.size());
		out.insert(out.end(), header.begin(), header.end());
		out.push_back('\n');
		out.push_back('\n');
		out.insert(out.end(), payload.begin(), payload.end());
		return out;
	}

	Envelope parseEnvelope(const uint8_t* data, size_t length) {
		Bytes blob(data, data + length);
		size_t separator = std::string::npos;
		for (size_t i = 0; i + 1 < blob.size(); i++) {
			if (blob[i] == '\n' && blob[i + 1] == '\n') {
				separator = i;
				break;
			}
		}

		std::string header_text;
		Bytes payload;
		if (separator == std::string::npos) {
			header_text.assign(blob.begin(), blob.end());
		} else {
			header_text.assign(blob.begin(), blob.begin() + separator);
			payload.assign(blob.begin() + separator + 2, blob.end());
		}

		std::map<std::string, std::string> fields;
		std::vector<std::pair<std::string, std::string>> extras;

		size_t start = 0;
		while (start <= header_text.size()) {
			size_t newline = header_text.find('\n', start);
			std::string line = newline == std::string::npos
				? header_text.substr(start)
				: header_text.substr(start, newline - start);
			if (newline == std::string::npos) {
				start = header_text.size() + 1;
			} else {
				start = newline + 1;
			}
			if (line.empty()) {
				continue;
			}
			if (!isPrintableAscii(line)) {
				throw Error("header must be ASCII");
			}
			size_t eq = line.find('=');
			if (eq == std::string::npos || eq == 0) {
				throw Error("malformed header line: '" + line + "'");
			}
			std::string key = line.substr(0, eq);
			std::string value = line.substr(eq + 1);
			bool known = false;
			for (size_t i = 0; i < FIELD_ORDER_COUNT; i++) {
				if (key == FIELD_ORDER[i]) {
					known = true;
					break;
				}
			}
			if (known) {
				fields[key] = value;
			} else {
				extras.emplace_back(key, value);
			}
		}

		for (size_t i = 0; i < REQUIRED_FIELDS_COUNT; i++) {
			auto it = fields.find(REQUIRED_FIELDS[i]);
			if (it == fields.end() || it->second.empty()) {
				throw Error(std::string("missing required field: ") + REQUIRED_FIELDS[i]);
			}
		}

		const std::string& version = fields["v"];
		if (version != "1") {
			throw Error("unsupported protocol version: '" + version + "'");
		}
		if (!isValidGrade(fields["grade"])) {
			throw Error("invalid grade: '" + fields["grade"] + "'");
		}
		if (!isValidCmd(fields["cmd"])) {
			throw Error("malformed cmd: '" + fields["cmd"] + "'");
		}
		if (!isLowerHex(fields["id"], 8)) {
			throw Error("malformed id: '" + fields["id"] + "'");
		}
		if (!isLowerHex(fields["src"], 32)) {
			throw Error("malformed src: '" + fields["src"] + "'");
		}
		if (!isLowerHex(fields["dst"], 32)) {
			throw Error("malformed dst: '" + fields["dst"] + "'");
		}
		for (const char* key : { "created", "ttl" }) {
			if (!isUnsigned(fields[key])) {
				throw Error(std::string("malformed ") + key + ": '" + fields[key] + "'");
			}
		}
		parseUint32(fields["created"]);
		const std::string* flag_list = findField(fields, "flags");
		if (flag_list != nullptr && !flag_list->empty()) {
			size_t start_flag = 0;
			while (start_flag <= flag_list->size()) {
				size_t comma = flag_list->find(',', start_flag);
				std::string flag = comma == std::string::npos
					? flag_list->substr(start_flag)
					: flag_list->substr(start_flag, comma - start_flag);
				if (comma == std::string::npos) {
					start_flag = flag_list->size() + 1;
				} else {
					start_flag = comma + 1;
				}
				if (flag.empty()) {
					continue;
				}
				if (!isKnownFlag(flag)) {
					throw Error("unknown flag: '" + flag + "'");
				}
			}
		}

		Envelope envelope(fields, payload);
		envelope.extras = std::move(extras);

		const std::string* claimed = findField(fields, "sha256");
		std::string claimed_digest = claimed == nullptr ? "" : *claimed;
		if (!payload.empty()) {
			if (claimed_digest.empty()) {
				throw Error("missing sha256 for non-empty payload");
			}
			if (!isLowerHex(claimed_digest, 64)) {
				throw Error("malformed sha256: '" + claimed_digest + "'");
			}
			if (claimed_digest != envelope.sha256Hex()) {
				throw Error("sha256 does not match payload");
			}
		} else if (!claimed_digest.empty()) {
			throw Error("sha256 present but payload is empty");
		}
		return envelope;
	}

	Envelope parseEnvelope(const Bytes& data) {
		return parseEnvelope(data.data(), data.size());
	}

}
