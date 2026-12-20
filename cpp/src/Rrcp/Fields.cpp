/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "Fields.h"

#include "Error.h"

namespace Rrcp {

	std::string quoteValue(const std::string& value) {
		if (value.empty()) {
			return "\"\"";
		}
		bool needs_quotes = value.find(' ') != std::string::npos ||
		                    value.find('"') != std::string::npos ||
		                    value.find('\\') != std::string::npos;
		if (!needs_quotes) {
			return value;
		}
		std::string out;
		out.reserve(value.size() + 2);
		out.push_back('"');
		for (char ch : value) {
			if (ch == '\\' || ch == '"') {
				out.push_back('\\');
			}
			out.push_back(ch);
		}
		out.push_back('"');
		return out;
	}

	std::vector<std::pair<std::string, std::string>> tokenize(const std::string& line) {
		std::vector<std::pair<std::string, std::string>> pairs;
		size_t i = 0;
		const size_t length = line.size();
		while (i < length) {
			while (i < length && line[i] == ' ') {
				i++;
			}
			if (i >= length) {
				break;
			}
			size_t eq = line.find('=', i);
			if (eq == std::string::npos) {
				throw Error("malformed token (no '='): " + line.substr(i));
			}
			std::string key = line.substr(i, eq - i);
			if (key.empty() || key.find(' ') != std::string::npos) {
				throw Error("malformed token key: " + key);
			}
			i = eq + 1;
			std::string value;
			if (i < length && line[i] == '"') {
				i++;
				std::string chars;
				while (true) {
					if (i >= length) {
						throw Error("unterminated quoted value: " + line);
					}
					char ch = line[i];
					if (ch == '\\' && i + 1 < length) {
						chars.push_back(line[i + 1]);
						i += 2;
						continue;
					}
					if (ch == '"') {
						i++;
						break;
					}
					chars.push_back(ch);
					i++;
				}
				value = chars;
			} else {
				size_t end = line.find(' ', i);
				if (end == std::string::npos) {
					value = line.substr(i);
					i = length;
				} else {
					value = line.substr(i, end - i);
					i = end;
				}
			}
			pairs.emplace_back(key, value);
		}
		return pairs;
	}

	std::string formatFields(const std::vector<std::pair<std::string, std::string>>& pairs) {
		std::string out;
		bool first = true;
		for (const auto& pair : pairs) {
			if (!first) {
				out.push_back(' ');
			}
			first = false;
			out += pair.first;
			out.push_back('=');
			out += quoteValue(pair.second);
		}
		return out;
	}

}
