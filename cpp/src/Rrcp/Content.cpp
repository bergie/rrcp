/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "Content.h"

#include <algorithm>

#include <cctype>

#include <cstdio>

#include <ctime>

#include <netinet/in.h>

#include <sys/socket.h>

#include <netdb.h>

#include <arpa/inet.h>

#include "Custody.h"
#include "Sha256.h"

namespace Rrcp {

	namespace {

		// Plural stat key per block kind (kind "slot" → slots).
		int& statFor(ContentStore::Stats& stats, const std::string& kind) {
			if (kind == "slot") return stats.slots;
			if (kind == "event") return stats.events;
			if (kind == "item") return stats.items;
			return stats.articles;
		}


		// Matches a block header line: "#! <kind> <length>[ key=value ...]".
		bool parseHeaderLine(
			const std::string& line,
			std::string& kind,
			size_t& length,
			std::map<std::string, std::string>& fields
		) {
			if (line.rfind("#! ", 0) != 0) {
				return false;
			}
			size_t position = 3;
			size_t space = line.find(' ', position);
			if (space == std::string::npos) {
				kind = line.substr(position);
				if (kind.empty()) {
					return false;
				}
				for (char c : kind) {
					if (!std::islower(static_cast<unsigned char>(c))) {
						return false;
					}
				}
				fields.clear();
				return true;
			}
			kind = line.substr(position, space - position);
			if (kind.empty()) {
				return false;
			}
			for (char c : kind) {
				if (!std::islower(static_cast<unsigned char>(c))) {
					return false;
				}
			}
			position = space + 1;
			space = line.find(' ', position);
			std::string lengthText =
				space == std::string::npos ? line.substr(position) : line.substr(position, space - position);
			if (lengthText.empty()) {
				return false;
			}
			for (char c : lengthText) {
				if (!std::isdigit(static_cast<unsigned char>(c))) {
					return false;
				}
			}
			length = static_cast<size_t>(std::stoull(lengthText));
			fields.clear();
			if (space == std::string::npos) {
				return true;
			}
			// key=value header fields, space-separated
			std::string rest = line.substr(space + 1);
			size_t start = 0;
			while (start < rest.size()) {
				size_t end = rest.find(' ', start);
				if (end == std::string::npos) {
					end = rest.size();
				}
				std::string token = rest.substr(start, end - start);
				size_t equals = token.find('=');
				if (equals != std::string::npos && equals > 0) {
					fields[token.substr(0, equals)] = token.substr(equals + 1);
				}
				start = end + 1;
			}
			return true;
		}

		std::string textOf(const Bytes& data) {
			return std::string(data.begin(), data.end());
		}

		Bytes bytesOf(const std::string& text) {
			return Bytes(text.begin(), text.end());
		}

		bool isHex16(const std::string& value) {
			if (value.size() != 16) {
				return false;
			}
			for (char c : value) {
				if (!std::isxdigit(static_cast<unsigned char>(c))) {
					return false;
				}
			}
			return true;
		}

		bool isDigits(const std::string& value) {
			if (value.empty()) {
				return false;
			}
			for (char c : value) {
				if (!std::isdigit(static_cast<unsigned char>(c))) {
					return false;
				}
			}
			return true;
		}

		bool isSlug(const std::string& value) {
			if (value.empty()) {
				return false;
			}
			for (char c : value) {
				if (!std::isalnum(static_cast<unsigned char>(c)) && c != '-' && c != '_') {
					return false;
				}
			}
			return true;
		}

		// The "rev=" value of an ndb file, or -1 when absent/corrupt.
		long readNdbRev(FileSystem* fs, const std::string& path) {
			if (!fs->isFile(path)) {
				return -1;
			}
			const std::string text = textOf(fs->readFile(path));
			size_t position = text.find("rev=");
			if (position == std::string::npos) {
				return -1;
			}
			position += 4;
			size_t end = position;
			while (end < text.size() && std::isdigit(static_cast<unsigned char>(text[end]))) {
				end++;
			}
			if (end == position) {
				return -1;
			}
			return std::stol(text.substr(position, end - position));
		}

		// Atomic write through the FileSystem seam: stage next to the
		// target and rename (the §2 crash-safety primitive).
		void atomicWrite(FileSystem* fs, const std::string& path, const Bytes& data) {
			size_t slash = path.rfind('/');
			fs->mkdirs(slash == std::string::npos ? "." : path.substr(0, slash));
			fs->writeFile(path + ".tmp", data);
			fs->rename(path + ".tmp", path);
		}

		// The value of one "key=value" line, or "" when absent (empty
		// values cannot occur: cursors and revs are digits).
		std::string readKey(FileSystem* fs, const std::string& path, const std::string& key) {
			if (!fs->isFile(path)) {
				return "";
			}
			const std::string text = textOf(fs->readFile(path));
			size_t start = 0;
			while (start <= text.size()) {
				size_t end = text.find('\n', start);
				if (end == std::string::npos) {
					end = text.size();
				}
				std::string line = text.substr(start, end - start);
				if (line.rfind(key + "=", 0) == 0) {
					return line.substr(key.size() + 1);
				}
				if (end == text.size()) {
					break;
				}
				start = end + 1;
			}
			return "";
		}

		// Append-or-replace one "key=value" line in an ndb file.
		void writeKey(FileSystem* fs, const std::string& path, const std::string& key, const std::string& value) {
			std::vector<std::string> lines;
			if (fs->isFile(path)) {
				const std::string text = textOf(fs->readFile(path));
				size_t start = 0;
				while (start <= text.size()) {
					size_t end = text.find('\n', start);
					if (end == std::string::npos) {
						end = text.size();
					}
					std::string line = text.substr(start, end - start);
					if (!line.empty() && line.rfind(key + "=", 0) != 0) {
						lines.push_back(line);
					}
					if (end == text.size()) {
						break;
					}
					start = end + 1;
				}
			}
			lines.push_back(key + "=" + value);
			std::string text;
			for (const auto& line : lines) {
				text += line + "\n";
			}
			atomicWrite(fs, path, bytesOf(text));
		}

	}

	Batch parseBatch(const Bytes& payload) {
		Batch batch;
		bool seenRefs = false;
		size_t position = 0;
		const size_t total = payload.size();
		while (position < total) {
			size_t lineEnd = total;
			for (size_t index = position; index < total; index++) {
				if (payload[index] == '\n') {
					lineEnd = index;
					break;
				}
			}
			std::string line = textOf(Bytes(payload.begin() + position, payload.begin() + lineEnd));
			position = lineEnd < total ? lineEnd + 1 : total;
			// trim like the canonical parser
			const char* whitespace = " \t\r\n";
			size_t start = line.find_first_not_of(whitespace);
			if (start == std::string::npos) {
				continue;
			}
			size_t end = line.find_last_not_of(whitespace);
			line = line.substr(start, end - start + 1);
			if (line.rfind("refs=", 0) == 0) {
				seenRefs = true;
				size_t cursor = 5;
				while (cursor < line.size()) {
					size_t space = line.find(' ', cursor);
					size_t tokenEnd = space == std::string::npos ? line.size() : space;
					if (tokenEnd > cursor) {
						std::string token = line.substr(cursor, tokenEnd - cursor);
						size_t colon = token.find(':');
						if (colon == std::string::npos) {
							throw BatchParseError("malformed ref entry: '" + token + "'");
						}
						batch.refs.emplace_back(token.substr(0, colon), token.substr(colon + 1));
					}
					if (space == std::string::npos) {
						break;
					}
					cursor = space + 1;
				}
				continue;
			}
			if (seenRefs && isSlug(line.substr(0, line.find(':'))) && line.find(':') != std::string::npos &&
			    isHex16(line.substr(line.find(':') + 1))) {
				// newline-continued refs entries (§4.1): bare slot:hash pairs
				size_t colon = line.find(':');
				batch.refs.emplace_back(line.substr(0, colon), line.substr(colon + 1));
				continue;
			}
			std::string kind;
			size_t length = 0;
			std::map<std::string, std::string> fields;
			if (!parseHeaderLine(line, kind, length, fields)) {
				throw BatchParseError("unparseable batch line: '" + line.substr(0, 60) + "'");
			}
			if (position + length > total) {
				throw BatchParseError(
					"truncated " + kind + " block: declared " + std::to_string(length) + ", got " +
					std::to_string(total - position)
				);
			}
			BatchBlock block;
			block.kind = kind;
			block.fields = fields;
			block.payload = Bytes(payload.begin() + position, payload.begin() + position + length);
			position += length;
			auto sha = fields.find("sha256");
			if (sha != fields.end() && !sha->second.empty()) {
				block.sha256 = sha->second;
				Bytes digest = sha256(block.payload);
				if (bytesToHex(digest) != block.sha256) {
					throw BatchParseError(kind + " block sha256 mismatch");
				}
			}
			batch.blocks.push_back(std::move(block));
		}
		return batch;
	}

	ContentStore::ContentStore(FileSystem* fs, const std::string& root, int64_t now)
		: _fs(fs), _root(root), _now(now) {}

	uint32_t ContentStore::timeOf() const {
		if (_now >= 0) {
			return static_cast<uint32_t>(_now);
		}
		return static_cast<uint32_t>(time(nullptr));
	}

	ContentStore::Stats ContentStore::applyBatch(const Bytes& payload) {
		Batch batch = parseBatch(payload);
		Stats stats;
		stats.refs = static_cast<int>(batch.refs.size());
		for (const auto& block : batch.blocks) {
			const char* outcome = APPLY_APPLIED;
			if (block.kind == "slot") {
				outcome = applySlot(block);
			} else if (block.kind == "event") {
				outcome = applyEvent(block);
			} else if (block.kind == "item") {
				outcome = applyItem(block);
			} else if (block.kind == "article") {
				outcome = applyArticle(block);
			} else {
				continue;  // unknown kinds are skipped (forward compatibility)
			}
			if (outcome == APPLY_APPLIED) {
				statFor(stats, block.kind)++;
			} else if (outcome == APPLY_STALE) {
				stats.stale++;
			} else {
				stats.invalid++;
			}
		}
		if (!batch.refs.empty()) {
			reconcileRefs(batch.refs);
		}
		return stats;
	}

	const char* ContentStore::applySlot(const BatchBlock& block) {
		auto name = block.fields.find("name");
		auto rev = block.fields.find("rev");
		if (name == block.fields.end() || name->second.empty() || rev == block.fields.end() ||
		    !isDigits(rev->second)) {
			return APPLY_INVALID;
		}
		std::string path = joinPath(joinPath(_root, "slots"), name->second + ".ndb");
		long current = readNdbRev(_fs, path);
		if (current >= 0 && std::stol(rev->second) <= current) {
			return APPLY_STALE;
		}
		atomicWrite(_fs, path, block.payload);
		return APPLY_APPLIED;
	}

	const char* ContentStore::applyEvent(const BatchBlock& block) {
		auto id = block.fields.find("id");
		if (id == block.fields.end() || !isSlug(id->second)) {
			return APPLY_INVALID;
		}
		atomicWrite(_fs, joinPath(joinPath(_root, "events"), id->second + ".ndb"), block.payload);
		return APPLY_APPLIED;
	}

	const char* ContentStore::applyItem(const BatchBlock& block) {
		auto slot = block.fields.find("slot");
		auto cursor = block.fields.find("cursor");
		if (slot == block.fields.end() || slot->second.empty() || cursor == block.fields.end() ||
		    !isDigits(cursor->second) ||
		    slot->second.find(' ') != std::string::npos) {
			return APPLY_INVALID;
		}
		// §8 containment: the slot names a directory under items/
		for (char c : slot->second) {
			if (!std::isalnum(static_cast<unsigned char>(c)) && c != '-') {
				return APPLY_INVALID;
			}
		}
		std::string cursorsPath = joinPath(joinPath(_root, "state"), "cursors.ndb");
		std::string current = readKey(_fs, cursorsPath, "cursor:" + slot->second);
		if (!current.empty() && std::stoll(cursor->second) <= std::stoll(current)) {
			return APPLY_STALE;
		}
		atomicWrite(
			_fs,
			joinPath(joinPath(joinPath(_root, "items"), slot->second), cursor->second + ".ndb"),
			block.payload
		);
		writeKey(_fs, cursorsPath, "cursor:" + slot->second, cursor->second);
		return APPLY_APPLIED;
	}

	const char* ContentStore::applyArticle(const BatchBlock& block) {
		auto urlHash = block.fields.find("url_hash");
		auto rev = block.fields.find("rev");
		if (urlHash == block.fields.end() || urlHash->second.empty() || rev == block.fields.end() ||
		    !isDigits(rev->second) || !isHex16(urlHash->second)) {
			return APPLY_INVALID;
		}
		std::string directory = joinPath(_root, joinPath("web", urlHash->second));
		std::string metaPath = joinPath(directory, "meta.ndb");
		long current = readNdbRev(_fs, metaPath);
		if (current >= 0 && std::stol(rev->second) <= current) {
			return APPLY_STALE;
		}
		atomicWrite(_fs, joinPath(directory, "body.md"), block.payload);
		std::string sha = block.sha256.empty()
			? bytesToHex(sha256(block.payload))
			: block.sha256;
		std::string meta =
			"url_hash=" + urlHash->second + "\n" +
			"rev=" + rev->second + "\n" +
			"payload_sha256=" + sha + "\n" +
			"updated=" + std::to_string(timeOf()) + "\n";
		atomicWrite(_fs, metaPath, bytesOf(meta));
		return APPLY_APPLIED;
	}

	void ContentStore::reconcileRefs(
		const std::vector<std::pair<std::string, std::string>>& refs
	) {
		std::string text;
		for (const auto& ref : refs) {
			text += ref.first + "\t" + ref.second + "\n";
		}
		atomicWrite(_fs, joinPath(joinPath(_root, "state"), "refs.tsv"), bytesOf(text));
	}

// -- content-fetch (§4.3) -------------------------------------------------

namespace {

	struct UrlParts {
		std::string scheme;
		std::string hostname;
		std::string username;
		std::string password;
	};

	// Minimal URL split: scheme://[user:pass@]host[:port][/path].
	// Hostname comparison is case-insensitive (lowercased here).
	UrlParts parseUrlUrl(const std::string& url) {
		UrlParts parts;
		const size_t schemeEnd = url.find(':');
		if (schemeEnd == std::string::npos) {
			return parts;
		}
		parts.scheme = url.substr(0, schemeEnd);
		for (char& c : parts.scheme) {
			c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
		}
		const std::string rest = url.substr(schemeEnd + 1);
		if (rest.rfind("//", 0) != 0) {
			return parts;
		}
		std::string authority = rest.substr(2);
		size_t pathStart = authority.find_first_of("/?#");
		if (pathStart != std::string::npos) {
			authority = authority.substr(0, pathStart);
		}
		const size_t at = authority.rfind('@');
		if (at != std::string::npos) {
			const std::string credentials = authority.substr(0, at);
			authority = authority.substr(at + 1);
			const size_t colon = credentials.find(':');
			parts.username = colon == std::string::npos
				? credentials
				: credentials.substr(0, colon);
			parts.password = colon == std::string::npos
				? ""
				: credentials.substr(colon + 1);
		}
		if (!authority.empty() && authority.front() == '[') {
			// bracketed IPv6 literal
			const size_t close = authority.find(']');
			parts.hostname = close == std::string::npos
				? authority
				: authority.substr(1, close - 1);
			return parts;
		}
		const size_t colon = authority.find(':');
		parts.hostname = colon == std::string::npos ? authority : authority.substr(0, colon);
		for (char& c : parts.hostname) {
			c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
		}
		return parts;
	}

	// Platform resolver behind the UrlResolver seam.
	std::vector<std::string> resolveHost(const std::string& host) {
		std::vector<std::string> addresses;
		addrinfo hints = {};
		hints.ai_family = AF_UNSPEC;
		addrinfo* result = nullptr;
		if (getaddrinfo(host.c_str(), nullptr, &hints, &result) != 0 || result == nullptr) {
			throw Error("url-unsafe: unresolvable host: " + host);
		}
		for (addrinfo* info = result; info != nullptr; info = info->ai_next) {
			char buffer[INET6_ADDRSTRLEN] = { 0 };
			const sockaddr* address = info->ai_addr;
			if (address->sa_family == AF_INET) {
				(void)inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in*>(address)->sin_addr, buffer, sizeof(buffer));
			} else if (address->sa_family == AF_INET6) {
				(void)inet_ntop(AF_INET6, &reinterpret_cast<const sockaddr_in6*>(address)->sin6_addr, buffer, sizeof(buffer));
			} else {
				continue;
			}
			addresses.push_back(buffer);
		}
		freeaddrinfo(result);
		if (addresses.empty()) {
			throw Error("url-unsafe: unresolvable host: " + host);
		}
		return addresses;
	}

}

const char* kindCollection(const std::string& kind) {
	if (kind == "article" || kind == "image") {
		return "feeds";
	}
	if (kind == "book") {
		return "books";
	}
	return nullptr;
}

bool parseDottedQuad(const std::string& address, int (&octets)[4]) {
	// Whole-string dotted quad: four decimal fields 0..255 separated by
	// dots. Digit runs accumulate with an overflow cap, so oversized
	// fields fail instead of wrapping — a field over 255 rejects the
	// whole parse (the address then falls through to the IPv6
	// classification rather than trusting a partial read).
	size_t index = 0;
	for (int field = 0; field < 4; ++field) {
		if (index >= address.size() || address[index] < '0' || address[index] > '9') {
			return false;
		}
		int value = 0;
		while (index < address.size() && address[index] >= '0' && address[index] <= '9') {
			value = value * 10 + (address[index] - '0');
			if (value > 255) {
				return false;
			}
			++index;
		}
		octets[field] = value;
		if (field < 3) {
			if (index >= address.size() || address[index] != '.') {
				return false;
			}
			++index;
		}
	}
	return index == address.size();
}

bool refusedAddress(const std::string& address) {
	// IPv4-mapped IPv6 (::ffff:a.b.c.d) reduces to its IPv4 rules
	if (address.rfind("::ffff:", 0) == 0 || address.rfind("::FFFF:", 0) == 0) {
		return refusedAddress(address.substr(7));
	}
	// dotted-quad IPv4, parsed by hand so the engine never imports
	// sscanf (bare platforms such as SolarOS export no scanf family)
	{
		int octets[4] = { 0, 0, 0, 0 };
		if (parseDottedQuad(address, octets)) {
			const int a = octets[0], b = octets[1];
			bool valid = true;
			for (int octet : octets) {
				if (octet < 0 || octet > 255) {
					valid = false;
				}
			}
			if (valid) {
				if (a == 0 || a == 10 || a == 127) return true;  // this-network, RFC 1918, loopback
				if (a == 169 && b == 254) return true;  // link-local (incl. cloud metadata)
				if (a == 172 && b >= 16 && b <= 31) return true;  // RFC 1918
				if (a == 192 && b == 168) return true;  // RFC 1918
				if (a == 192 && b == 0) return true;  // protocol assignments / 6to4 relay
				if (a == 198 && (b == 18 || b == 19)) return true;  // benchmarking
				if (a >= 224) return true;  // multicast (224/4), reserved (240/4), broadcast
				return false;
			}
		}
	}
	// IPv6 (brackets stripped, lowercased)
	std::string text;
	for (char c : address) {
		if (c != '[' && c != ']') {
			text += static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
		}
	}
	if (text.find(':') == std::string::npos) {
		return false;
	}
	if (text == "::" || text == "::1") {
		return true;  // unspecified, loopback
	}
	// leading group before the first colon (hextets are zero-padded-free
	// up to four hex digits; a single leading zero pair still classifies
	// correctly on the first byte pair)
	size_t headEnd = text.find(':');
	std::string head = text.substr(0, headEnd);
	if (head.size() < 4) {
		head = std::string(4 - head.size(), '0') + head;
	}
	const std::string pair = head.substr(0, 2);
	if (pair == "fe" || pair == "fc" || pair == "fd") {
		return true;  // link-local fe80::/10, ULA fc00::/7
	}
	if (pair == "ff") {
		return true;  // multicast ff00::/8
	}
	return false;
}

void ssrfCheckUrl(const std::string& url, const UrlResolver& resolve) {
	const UrlParts parts = parseUrlUrl(url);
	if (parts.scheme != "http" && parts.scheme != "https" && parts.scheme != "gemini") {
		throw Error("url-unsafe: refused scheme '" + parts.scheme + "'");
	}
	const std::string host = parts.hostname;
	if (host.empty()) {
		throw Error("url-unsafe: no host");
	}
	if (!parts.username.empty() || !parts.password.empty()) {
		throw Error("url-unsafe: credentials in URL");
	}
	const std::vector<std::string> addresses =
		resolve ? resolve(host) : resolveHost(host);
	for (const auto& address : addresses) {
		if (refusedAddress(address)) {
			throw Error("url-unsafe: " + host + " resolves into a refused range (" + address + ")");
		}
	}
}

std::string writeFetchJob(
	FileSystem* fs,
	const std::string& inbox,
	const std::string& url,
	const std::string& kind,
	const std::string& jobId
) {
	fs->mkdirs(inbox);
	int sequence = 0;
	for (const auto& name : fs->listDir(inbox)) {
		if (name.size() == 12 && name.substr(8) == ".msg") {
			bool digits = true;
			for (size_t index = 0; index < 8; index++) {
				if (!std::isdigit(static_cast<unsigned char>(name[index]))) {
					digits = false;
				}
			}
			if (digits) {
				sequence = std::max(sequence, std::stoi(name.substr(0, 8)));
			}
		}
	}
	sequence += 1;
	const std::string id = jobId.empty() ? randomJobId() : jobId;
	const std::string content =
		"schema: reader/fetch\n"
		"id: " + id + "\n"
		"\n"
		"url: " + url + "\n"
		"kind: " + kind + "\n"
		"--end--\n";
	char name[13];
	std::snprintf(name, sizeof(name), "%08d.msg", sequence);
	const std::string path = joinPath(inbox, name);
	fs->writeFile(path + ".tmp", bytesOf(content));
	fs->rename(path + ".tmp", path);
	return path;
}

}
