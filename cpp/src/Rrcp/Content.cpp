/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "Content.h"

#include <cctype>

#include <ctime>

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

}
