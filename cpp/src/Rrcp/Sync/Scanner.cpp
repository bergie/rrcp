/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "Scanner.h"

#include <ctime>

#include <algorithm>

#include "../Bytes.h"
#include "../Sha256.h"

namespace Rrcp {

	const char* const MANDATORY_IGNORE[] = {
		".rrcp-tmp",
		".stfolder",
		".stversions",
		".syncthing.*.tmp",
	};
	const size_t MANDATORY_IGNORE_COUNT =
		sizeof(MANDATORY_IGNORE) / sizeof(MANDATORY_IGNORE[0]);

	namespace {

		// fnmatch-style glob: '*' matches any run, '?' one character. All
		// other characters match literally (§6.1 patterns are simple).
		bool globMatch(const std::string& pattern, const std::string& text) {
			size_t p = 0;
			size_t t = 0;
			size_t starP = std::string::npos;
			size_t starT = 0;
			while (t < text.size()) {
				if (p < pattern.size() && (pattern[p] == '?' || pattern[p] == text[t])) {
					p++;
					t++;
				} else if (p < pattern.size() && pattern[p] == '*') {
					starP = p++;
					starT = t;
				} else if (starP != std::string::npos) {
					p = starP + 1;
					t = ++starT;
				} else {
					return false;
				}
			}
			while (p < pattern.size() && pattern[p] == '*') {
				p++;
			}
			return p == pattern.size();
		}

	}

	bool isIgnored(const std::string& relpath, const std::vector<std::string>& patterns) {
		std::string name = relpath;
		size_t slash = relpath.find_last_of('/');
		if (slash != std::string::npos) {
			name = relpath.substr(slash + 1);
		}
		for (size_t i = 0; i < patterns.size() + MANDATORY_IGNORE_COUNT; i++) {
			const char* pattern =
				i < patterns.size() ? patterns[i].c_str() : MANDATORY_IGNORE[i - patterns.size()];
			if (globMatch(pattern, name) || globMatch(pattern, relpath)) {
				return true;
			}
		}
		return false;
	}

	std::string hashFile(FileSystem& fs, const std::string& path) {
		return bytesToHex(sha256(fs.readFile(path)));
	}

	ShareScanner::ShareScanner(SyncIndex& index, const std::string& root, FileSystem* fs, int64_t now)
		: _index(&index),
		_root(root),
		_fs(fs),
		_now(now)
	{}

	uint32_t ShareScanner::timeNow() const {
		return _now >= 0 ? uint32_t(_now) : uint32_t(time(nullptr));
	}

	ScanResult ShareScanner::scan() {
		ScanResult result;
		std::set<std::string> seen;
		walk("", seen, result.changed, result.skipped);
		// index entries without a disk counterpart become tombstones, so
		// a deletion on this node propagates to peers
		for (const auto& entry : _index->entries) {
			if (entry.second.deleted || seen.count(entry.first)) {
				continue;
			}
			FileEntry tombstone = _index->bumpEntry(
				entry.first, EMPTY_SHA256, timeNow(), 0, true
			);
			result.changed.push_back(tombstone);
		}
		return result;
	}

	void ShareScanner::walk(
		const std::string& relDir,
		std::set<std::string>& seen,
		std::vector<FileEntry>& changed,
		std::vector<std::string>& skipped
	) {
		std::string directory = relDir.empty() ? _root : joinPath(_root, relDir);
		std::vector<std::string> names = _fs->listDir(directory);
		std::sort(names.begin(), names.end());
		for (const auto& name : names) {
			std::string rel = relDir.empty() ? name : relDir + "/" + name;
			std::string full = joinPath(_root, rel);
			if (_fs->isDir(full)) {
				// never descend into a symlinked directory (§8; mirrors
				// os.walk followlinks=False)
				if (!_fs->isSymlink(full) && !isIgnored(rel, _index->ignore)) {
					walk(rel, seen, changed, skipped);
				}
				continue;
			}
			if (isIgnored(rel, _index->ignore)) {
				continue;
			}
			// §8: a symlinked file would be read (and its target
			// exfiltrated into the manifest) or replaced on write; never
			// version symlinks. Platforms without symlinks report none.
			if (_fs->isSymlink(full)) {
				continue;
			}
			size_t size = _fs->fileSize(full);
			if (size > _index->max_file_bytes) {
				skipped.push_back(rel);
				continue;
			}
			std::string digest = hashFile(*_fs, full);
			uint32_t mtime = uint32_t(_fs->mtime(full));
			auto existing = _index->entries.find(rel);
			if (existing == _index->entries.end() || existing->second.deleted) {
				FileEntry entry = _index->bumpEntry(rel, digest, mtime, uint32_t(size), false);
				changed.push_back(entry);
			} else if (existing->second.sha256 != digest || existing->second.size != uint32_t(size)) {
				FileEntry entry = _index->bumpEntry(rel, digest, mtime, uint32_t(size), false);
				changed.push_back(entry);
			} else {
				existing->second.mtime = mtime;
			}
			seen.insert(rel);
		}
	}

}
