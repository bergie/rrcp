/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "Delta.h"

#include "../Error.h"
#include "../Fields.h"
#include "Index.h"
#include "../Sha256.h"

namespace Rrcp {

	const char* const FILE_DIRECTIVE = "rncp-file";
	const char* const DEL_DIRECTIVE = "rncp-del";

	namespace {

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

		uint32_t parseUint(const std::string& text) {
			uint64_t value = 0;
			for (char ch : text) {
				value = value * 10 + (uint64_t)(ch - '0');
				if (value > 0xFFFFFFFFull) {
					throw Error("malformed unsigned value: '" + text + "'");
				}
			}
			return (uint32_t)value;
		}

		// Parse key=value tokens into a map, rejecting duplicates.
		std::map<std::string, std::string> parseKv(const std::vector<std::string>& tokens) {
			std::string joined;
			for (size_t i = 0; i < tokens.size(); i++) {
				if (i > 0) {
					joined.push_back(' ');
				}
				joined += tokens[i];
			}
			std::map<std::string, std::string> fields;
			for (const auto& pair : tokenize(joined)) {
				auto it = fields.find(pair.first);
				if (it != fields.end()) {
					throw Error("malformed delta header field: duplicate '" + pair.first + "'");
				}
				fields[pair.first] = pair.second;
			}
			return fields;
		}

		void requireField(const std::map<std::string, std::string>& fields, const char* key) {
			if (fields.find(key) == fields.end()) {
				throw Error(std::string("delta header missing ") + key);
			}
		}

	}

	void validateRelPath(const std::string& path) {
		bool unsafe = path.empty() || path[0] == '/';
		if (!unsafe) {
			size_t start = 0;
			while (start <= path.size()) {
				size_t slash = path.find('/', start);
				std::string part = slash == std::string::npos
					? path.substr(start)
					: path.substr(start, slash - start);
				if (slash == std::string::npos) {
					start = path.size() + 1;
				} else {
					start = slash + 1;
				}
				if (part.empty() || part == "." || part == "..") {
					unsafe = true;
					break;
				}
			}
			if (path.find('\\') != std::string::npos ||
			    path.find('\n') != std::string::npos ||
			    path.find('\r') != std::string::npos ||
			    path.find('\0') != std::string::npos) {
				unsafe = true;
			}
		}
		if (unsafe) {
			throw Error("unsafe share path: '" + path + "'");
		}
	}

	void DeltaWriter::addFile(
		const std::string& path,
		const Bytes& data,
		uint32_t mtime,
		const std::map<std::string, uint32_t>& ver,
		const std::string& sha256
	) {
		validateRelPath(path);
		std::string digest = sha256.empty() ? sha256_hex(data) : sha256;
		std::string header = "#! " + std::string(FILE_DIRECTIVE) + " " +
			std::to_string(data.size()) + " " +
			formatFields({
				{"path", path},
				{"sha256", digest},
				{"mtime", std::to_string(mtime)},
				{"ver", formatVer(ver)},
			}) + "\n";
		_buf.insert(_buf.end(), header.begin(), header.end());
		_buf.insert(_buf.end(), data.begin(), data.end());
	}

	void DeltaWriter::addDeletion(
		const std::string& path,
		uint32_t mtime,
		const std::map<std::string, uint32_t>& ver
	) {
		validateRelPath(path);
		std::string header = "#! " + std::string(DEL_DIRECTIVE) + " " +
			formatFields({
				{"path", path},
				{"mtime", std::to_string(mtime)},
				{"ver", formatVer(ver)},
			}) + "\n";
		_buf.insert(_buf.end(), header.begin(), header.end());
	}

	DeltaReader::DeltaReader(const Bytes& stream) : _stream(stream), _cursor(0) {}

	bool DeltaReader::next(DeltaEvent& out) {
		// One header line at a time — the §8 line-buffer bound.
		size_t newline = std::string::npos;
		for (size_t i = _cursor; i < _stream.size(); i++) {
			if (_stream[i] == '\n') {
				newline = i;
				break;
			}
		}
		if (newline == std::string::npos) {
			// Trailing bytes without a newline are an unterminated header.
			if (_cursor < _stream.size()) {
				throw Error("unterminated delta header");
			}
			return false;
		}
		std::string line(_stream.begin() + _cursor, _stream.begin() + newline);
		_cursor = newline + 1;
		if (line.empty()) {
			return next(out);
		}

		// Split on spaces into tokens: "#!", directive, then parameters.
		std::vector<std::string> tokens;
		{
			size_t start = 0;
			while (start <= line.size()) {
				size_t space = line.find(' ', start);
				std::string token = space == std::string::npos
					? line.substr(start)
					: line.substr(start, space - start);
				if (space == std::string::npos) {
					start = line.size() + 1;
				} else {
					start = space + 1;
				}
				tokens.push_back(token);
			}
		}
		if (tokens.size() < 2 || tokens[0] != "#!") {
			throw Error("malformed delta header: '" + line + "'");
		}
		const std::string& directive = tokens[1];

		if (directive == FILE_DIRECTIVE) {
			// "#! rncp-file <length> key=value ..." — length is a bare
			// token, then the remaining tokens rejoin into a quoted-token
			// field stream. Length tokens never contain spaces, so the
			// rejoin is lossless (quotes survive verbatim).
			if (tokens.size() < 3 || !isUnsigned(tokens[2])) {
				throw Error("missing byte length in delta header: '" + line + "'");
			}
			size_t length = (size_t)parseUint(tokens[2]);
			std::vector<std::string> fields_tokens(tokens.begin() + 3, tokens.end());
			std::map<std::string, std::string> fields = parseKv(fields_tokens);
			for (const char* key : { "path", "sha256", "mtime", "ver" }) {
				requireField(fields, key);
			}
			validateRelPath(fields["path"]);
			if (!isUnsigned(fields["mtime"])) {
				throw Error("malformed mtime for '" + fields["path"] + "'");
			}
			if (_cursor + length > _stream.size()) {
				throw Error("truncated delta payload for '" + fields["path"] + "'");
			}
			Bytes data(_stream.begin() + _cursor, _stream.begin() + _cursor + length);
			_cursor += length;
			std::string actual = sha256_hex(data);
			if (actual != fields["sha256"]) {
				throw Error("sha256 mismatch for '" + fields["path"] + "'");
			}
			out = DeltaEvent{
				DeltaEvent::Type::File,
				fields["path"],
				fields["sha256"],
				parseUint(fields["mtime"]),
				parseVer(fields["ver"]),
				std::move(data),
			};
			return true;
		}

		if (directive == DEL_DIRECTIVE) {
			std::map<std::string, std::string> fields = parseKv(
				std::vector<std::string>(tokens.begin() + 2, tokens.end())
			);
			for (const char* key : { "path", "mtime", "ver" }) {
				requireField(fields, key);
			}
			validateRelPath(fields["path"]);
			if (!isUnsigned(fields["mtime"])) {
				throw Error("malformed mtime for '" + fields["path"] + "'");
			}
			out = DeltaEvent{
				DeltaEvent::Type::Deletion,
				fields["path"],
				"",
				parseUint(fields["mtime"]),
				parseVer(fields["ver"]),
				Bytes(),
			};
			return true;
		}

		throw Error("unknown delta directive: '" + directive + "'");
	}

}
