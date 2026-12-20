/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "Index.h"

#include "../Error.h"
#include "../Fields.h"
#include "../Sha256.h"

namespace Rrcp {

	const char* const EMPTY_SHA256 =
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

	const char* const DEFAULT_IGNORE[] = {
		".*", "*.tmp", "*.sync-conflict-*",
	};
	const size_t DEFAULT_IGNORE_COUNT =
		sizeof(DEFAULT_IGNORE) / sizeof(DEFAULT_IGNORE[0]);

	bool isValidNodeName(const std::string& name) {
		if (name.empty()) {
			return false;
		}
		char first = name[0];
		if (!((first >= '0' && first <= '9') || (first >= 'A' && first <= 'Z') ||
		      (first >= 'a' && first <= 'z'))) {
			return false;
		}
		for (char ch : name) {
			if (!((ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'Z') ||
			      (ch >= 'a' && ch <= 'z') || ch == '_' || ch == '-')) {
				return false;
			}
		}
		return true;
	}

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

		std::vector<std::string> defaultIgnore() {
			return std::vector<std::string>(DEFAULT_IGNORE, DEFAULT_IGNORE + DEFAULT_IGNORE_COUNT);
		}

	}

	std::map<std::string, uint32_t> parseVer(const std::string& value) {
		std::map<std::string, uint32_t> vector;
		size_t start = 0;
		while (start <= value.size()) {
			size_t comma = value.find(',', start);
			std::string pair = comma == std::string::npos
				? value.substr(start)
				: value.substr(start, comma - start);
			if (comma == std::string::npos) {
				start = value.size() + 1;
			} else {
				start = comma + 1;
			}
			// Python strips whitespace around each pair.
			size_t begin = pair.find_first_not_of(" \t\r\n");
			size_t end = pair.find_last_not_of(" \t\r\n");
			if (begin == std::string::npos) {
				continue;
			}
			pair = pair.substr(begin, end - begin + 1);
			if (pair.empty()) {
				continue;
			}
			size_t colon = pair.find(':');
			if (colon == std::string::npos || colon == 0 ||
			    !isValidNodeName(pair.substr(0, colon)) ||
			    !isUnsigned(pair.substr(colon + 1))) {
				throw Error("malformed version vector entry: '" + pair + "'");
			}
			vector[pair.substr(0, colon)] = parseUint(pair.substr(colon + 1));
		}
		return vector;
	}

	std::string formatVer(const std::map<std::string, uint32_t>& vector) {
		std::string out;
		bool first = true;
		// std::map iterates in sorted key order, matching Python's sorted().
		for (const auto& pair : vector) {
			if (!first) {
				out.push_back(',');
			}
			first = false;
			out += pair.first;
			out.push_back(':');
			out += std::to_string(pair.second);
		}
		return out;
	}

	Verdict compareVectors(
		const std::map<std::string, uint32_t>& a, const std::map<std::string, uint32_t>& b
	) {
		if (a == b) {
			return Verdict::EQUAL;
		}
		bool a_dominates = true;
		for (const auto& pair : b) {
			auto it = a.find(pair.first);
			if (it == a.end() || it->second < pair.second) {
				a_dominates = false;
				break;
			}
		}
		bool b_dominates = true;
		for (const auto& pair : a) {
			auto it = b.find(pair.first);
			if (it == b.end() || it->second < pair.second) {
				b_dominates = false;
				break;
			}
		}
		if (a_dominates && b_dominates) {
			return Verdict::EQUAL;
		}
		if (a_dominates) {
			return Verdict::NEWER;
		}
		if (b_dominates) {
			return Verdict::OLDER;
		}
		return Verdict::CONFLICT;
	}

	void validateSharePath(const std::string& path) {
		bool unsafe = path.empty() || path[0] == '/';
		if (!unsafe) {
			// ".." path segments, plus the framing characters rejected on
			// the wire (§8): backslash, newline, carriage return, NUL.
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
				if (part == "..") {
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

	FileEntry::FileEntry() : mtime(0), size(0), deleted(false) {}

	FileEntry::FileEntry(
		std::string entry_path,
		std::string entry_sha256,
		uint32_t entry_mtime,
		uint32_t entry_size,
		std::map<std::string, uint32_t> entry_ver,
		bool entry_deleted
	) : path(std::move(entry_path)),
		sha256(std::move(entry_sha256)),
		mtime(entry_mtime),
		size(entry_size),
		ver(std::move(entry_ver)),
		deleted(entry_deleted) {
		validateSharePath(path);
		if (!isLowerHex(sha256, 64)) {
			throw Error("malformed sha256 for '" + path + "'");
		}
	}

	FileEntry FileEntry::fromLine(const std::string& line) {
		std::vector<std::pair<std::string, std::string>> pairs;
		try {
			pairs = tokenize(line);
		} catch (const Error& error) {
			throw Error(error.what());
		}
		std::map<std::string, std::string> fields;
		for (const auto& pair : pairs) {
			fields[pair.first] = pair.second;
		}
		const char* required[] = { "path", "sha256", "mtime", "size", "ver", "deleted" };
		for (const char* key : required) {
			if (fields.find(key) == fields.end()) {
				throw Error(std::string("index entry missing ") + key + ": " + line);
			}
		}
		if (!isUnsigned(fields["mtime"]) || !isUnsigned(fields["size"])) {
			throw Error("malformed timestamps in: " + line);
		}
		if (fields["deleted"] != "0" && fields["deleted"] != "1") {
			throw Error("malformed deleted flag in: " + line);
		}
		return FileEntry(
			fields["path"],
			fields["sha256"],
			parseUint(fields["mtime"]),
			parseUint(fields["size"]),
			parseVer(fields["ver"]),
			fields["deleted"] == "1"
		);
	}

	std::string FileEntry::toLine() const {
		return formatFields({
			{"path", path},
			{"sha256", sha256},
			{"mtime", std::to_string(mtime)},
			{"size", std::to_string(size)},
			{"ver", formatVer(ver)},
			{"deleted", deleted ? "1" : "0"},
		});
	}

	Verdict FileEntry::compare(const FileEntry& other) const {
		return compareVectors(ver, other.ver);
	}

	SyncIndex::SyncIndex(
		std::string index_share,
		std::string index_root,
		std::string index_node,
		uint32_t index_seq,
		uint32_t index_max_file_bytes,
		std::vector<std::string> index_ignore,
		std::map<std::string, FileEntry> index_entries
	) : share(std::move(index_share)),
		root(std::move(index_root)),
		node(std::move(index_node)),
		seq(index_seq),
		max_file_bytes(index_max_file_bytes),
		ignore(std::move(index_ignore)),
		entries(std::move(index_entries)) {
		if (ignore.empty()) {
			ignore = defaultIgnore();
		}
		if (!isValidNodeName(node)) {
			throw Error("malformed node name: '" + node + "'");
		}
	}

	SyncIndex SyncIndex::parse(const std::string& text) {
		size_t separator = text.find("\n\n");
		if (separator == std::string::npos) {
			throw Error("share index missing blank line after header");
		}
		std::string header_blob = text.substr(0, separator);
		std::string entry_blob = text.substr(separator + 2);

		std::map<std::string, std::string> header;
		size_t start = 0;
		while (start <= header_blob.size()) {
			size_t newline = header_blob.find('\n', start);
			std::string line = newline == std::string::npos
				? header_blob.substr(start)
				: header_blob.substr(start, newline - start);
			if (newline == std::string::npos) {
				start = header_blob.size() + 1;
			} else {
				start = newline + 1;
			}
			if (line.empty()) {
				continue;
			}
			size_t eq = line.find('=');
			if (eq == std::string::npos || eq == 0) {
				throw Error("malformed header line: '" + line + "'");
			}
			header[line.substr(0, eq)] = line.substr(eq + 1);
		}
		for (const char* key : { "share", "root", "node" }) {
			auto it = header.find(key);
			if (it == header.end() || it->second.empty()) {
				throw Error(std::string("share index missing ") + key);
			}
		}

		std::map<std::string, FileEntry> entries;
		start = 0;
		while (start <= entry_blob.size()) {
			size_t newline = entry_blob.find('\n', start);
			std::string line = newline == std::string::npos
				? entry_blob.substr(start)
				: entry_blob.substr(start, newline - start);
			if (newline == std::string::npos) {
				start = entry_blob.size() + 1;
			} else {
				start = newline + 1;
			}
			if (line.empty()) {
				continue;
			}
			FileEntry entry = FileEntry::fromLine(line);
			if (entries.find(entry.path) != entries.end()) {
				throw Error("duplicate index path: '" + entry.path + "'");
			}
			entries[entry.path] = entry;
		}

		std::string seq_raw = header.count("seq") ? header["seq"] : "0";
		if (!isUnsigned(seq_raw)) {
			throw Error("malformed seq: '" + seq_raw + "'");
		}
		std::string max_raw = header.count("max_file_bytes") ? header["max_file_bytes"] : "65536";
		if (!isUnsigned(max_raw)) {
			throw Error("malformed max_file_bytes: '" + max_raw + "'");
		}
		std::vector<std::string> ignore;
		{
			std::string raw = header.count("ignore") ? header["ignore"] : "";
			size_t start_token = 0;
			while (start_token <= raw.size()) {
				size_t space = raw.find(' ', start_token);
				std::string part = space == std::string::npos
					? raw.substr(start_token)
					: raw.substr(start_token, space - start_token);
				if (space == std::string::npos) {
					start_token = raw.size() + 1;
				} else {
					start_token = space + 1;
				}
				if (!part.empty()) {
					ignore.push_back(part);
				}
			}
		}
		return SyncIndex(
			header["share"],
			header["root"],
			header["node"],
			parseUint(seq_raw),
			parseUint(max_raw),
			ignore,
			entries
		);
	}

	SyncIndex SyncIndex::parse(const Bytes& data) {
		return parse(std::string(data.begin(), data.end()));
	}

	std::string SyncIndex::serialize() const {
		std::string out;
		out += "share=" + share + "\n";
		out += "root=" + root + "\n";
		out += "node=" + node + "\n";
		out += "seq=" + std::to_string(seq) + "\n";
		out += "max_file_bytes=" + std::to_string(max_file_bytes) + "\n";
		out += "ignore=";
		for (size_t i = 0; i < ignore.size(); i++) {
			if (i > 0) {
				out.push_back(' ');
			}
			out += ignore[i];
		}
		out += "\n\n";
		// std::map iterates in sorted key order — the §6.1 path sort.
		for (const auto& pair : entries) {
			out += pair.second.toLine() + "\n";
		}
		return out;
	}

	uint32_t SyncIndex::bumpSeq() {
		seq += 1;
		return seq;
	}

	FileEntry SyncIndex::bumpEntry(
		const std::string& path,
		const std::string& sha256,
		uint32_t mtime,
		uint32_t size,
		bool deleted
	) {
		std::map<std::string, uint32_t> ver;
		auto it = entries.find(path);
		if (it == entries.end()) {
			ver[node] = 1;
		} else {
			ver = it->second.ver;
			auto counter = ver.find(node);
			if (counter == ver.end()) {
				ver[node] = 1;
			} else {
				ver[node] = counter->second + 1;
			}
		}
		FileEntry entry(
			path,
			deleted && sha256.empty() ? EMPTY_SHA256 : sha256,
			mtime,
			size,
			ver,
			deleted
		);
		entries[path] = entry;
		return entry;
	}

	std::vector<std::string> SyncIndex::pruneTombstones(uint32_t now, uint32_t horizon) {
		std::vector<std::string> expired;
		for (auto it = entries.begin(); it != entries.end();) {
			// Signed comparison: Python allows a tombstone whose mtime is in
			// the future (clock skew) — negative age never expires.
			if (it->second.deleted &&
			    (int64_t)now - (int64_t)it->second.mtime > (int64_t)horizon) {
				expired.push_back(it->first);
				it = entries.erase(it);
			} else {
				++it;
			}
		}
		return expired;
	}

}
