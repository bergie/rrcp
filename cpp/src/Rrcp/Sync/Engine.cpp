/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "Engine.h"

#include <ctime>

#include <algorithm>

#include "../Bytes.h"
#include "../Error.h"
#include "../Sha256.h"
#include "Scanner.h"

namespace Rrcp {

	const char* const STAGING_DIR = ".rrcp-tmp";

	namespace {

		// The parent directory of *path* ("" when no slash).
		std::string directoryName(const std::string& path) {
			size_t slash = path.find_last_of('/');
			if (slash == std::string::npos) {
				return "";
			}
			return path.substr(0, slash);
		}

	}

	std::string conflictName(const std::string& path, const std::string& node, uint32_t now) {
		time_t stamp = time_t(now);
		struct tm parts;
		gmtime_r(&stamp, &parts);
		char text[32];
		std::strftime(text, sizeof(text), "%Y%m%d-%H%M%S", &parts);
		std::string stem = path;
		std::string ext;
		size_t dot = path.find_last_of('.');
		size_t slash = path.find_last_of('/');
		// only split off a suffix that belongs to the final component
		if (dot != std::string::npos && (slash == std::string::npos || dot > slash) && dot > 0) {
			stem = path.substr(0, dot);
			ext = path.substr(dot);
		}
		return stem + ".sync-conflict-" + text + "-" + node + ext;
	}

	Bytes buildManifest(const std::vector<FileEntry>& entries) {
		std::vector<FileEntry> sorted = entries;
		std::sort(sorted.begin(), sorted.end(),
			[](const FileEntry& a, const FileEntry& b) { return a.path < b.path; });
		std::string out;
		for (const auto& entry : sorted) {
			out += entry.toLine() + "\n";
		}
		return Bytes(out.begin(), out.end());
	}

	std::vector<FileEntry> parseManifest(const Bytes& payload) {
		std::vector<FileEntry> entries;
		std::string text(payload.begin(), payload.end());
		size_t start = 0;
		while (start <= text.size()) {
			size_t end = text.find('\n', start);
			if (end == std::string::npos) {
				end = text.size();
			}
			std::string line = text.substr(start, end - start);
			start = end + 1;
			if (!line.empty()) {
				entries.push_back(FileEntry::fromLine(line));
			}
			if (end == text.size()) {
				break;
			}
		}
		return entries;
	}

	// -- SyncEngine ------------------------------------------------------------

	SyncEngine::SyncEngine(
		SyncIndex& index,
		const std::string& root,
		FileSystem* fs,
		int64_t now,
		const std::string& persistPath
	) : _index(index),
		_root(root),
		_fs(fs),
		_now(now),
		_persistPath(persistPath)
	{}

	uint32_t SyncEngine::timeNow() const {
		return _now >= 0 ? uint32_t(_now) : uint32_t(time(nullptr));
	}

	ScanResult SyncEngine::scan() {
		ShareScanner scanner(_index, _root, _fs, _now);
		ScanResult result = scanner.scan();
		if (!result.changed.empty()) {
			persist();
		}
		return result;
	}

	void SyncEngine::persist() {
		if (_persistPath.empty()) {
			return;
		}
		std::string directory;
		size_t slash = _persistPath.find_last_of('/');
		if (slash != std::string::npos) {
			directory = _persistPath.substr(0, slash);
		}
		if (!directory.empty()) {
			_fs->mkdirs(directory);
		}
		std::string staging = _persistPath + ".tmp";
		std::string text = _index.serialize();
		_fs->writeFile(staging, Bytes(text.begin(), text.end()));
		_fs->rename(staging, _persistPath);
	}

	Bytes SyncEngine::manifestPayload() {
		std::vector<FileEntry> entries;
		entries.reserve(_index.entries.size());
		for (const auto& entry : _index.entries) {
			entries.push_back(entry.second);
		}
		return buildManifest(entries);
	}

	ManifestDecision SyncEngine::receiveManifest(const Bytes& payload) {
		ManifestDecision decision;
		DeltaWriter writer;
		for (const FileEntry& entry : parseManifest(payload)) {
			auto localIt = _index.entries.find(entry.path);
			if (localIt == _index.entries.end()) {
				if (!entry.deleted) {
					decision.pull.push_back(entry.path);
				}
				continue;
			}
			const FileEntry& local = localIt->second;
			Verdict verdict = local.compare(entry);
			if (verdict == Verdict::EQUAL) {
				if (local.sha256 != entry.sha256 || local.deleted != entry.deleted) {
					// same history but divergent content: resolve as conflict
					decision.conflicts.push_back(entry.path);
					if (!entry.deleted && !local.deleted) {
						decision.pull.push_back(entry.path);
					}
				}
				continue;
			}
			if (verdict == Verdict::NEWER) {
				stagePush(writer, local);
			} else if (verdict == Verdict::OLDER) {
				// remote will push its delta; only request when it may not
				if (!entry.deleted && entry.sha256 != local.sha256) {
					decision.pull.push_back(entry.path);
				}
			} else {
				decision.conflicts.push_back(entry.path);
				if (!entry.deleted && !local.deleted && entry.sha256 != local.sha256) {
					decision.pull.push_back(entry.path);
				}
			}
		}
		decision.delta = writer.bytes();
		return decision;
	}

	void SyncEngine::stagePush(DeltaWriter& writer, const FileEntry& local) {
		if (local.deleted) {
			writer.addDeletion(local.path, local.mtime, local.ver);
			return;
		}
		std::string full = joinPath(_root, local.path);
		if (!_fs->isFile(full)) {
			// entry says the file exists but it is gone locally: scan would
			// have tombstoned it, so nothing to push this round
			return;
		}
		writer.addFile(local.path, _fs->readFile(full), local.mtime, local.ver, local.sha256);
	}

	Bytes SyncEngine::buildPushDelta(const std::vector<FileEntry>& entries) {
		DeltaWriter writer;
		for (const auto& entry : entries) {
			stagePush(writer, entry);
		}
		return writer.bytes();
	}

	Bytes SyncEngine::buildPullDelta(const std::vector<std::string>& paths) {
		DeltaWriter writer;
		for (const auto& path : paths) {
			validateRelPath(path);
			auto entryIt = _index.entries.find(path);
			if (entryIt == _index.entries.end() || entryIt->second.deleted) {
				continue;
			}
			std::string full = joinPath(_root, path);
			if (!_fs->isFile(full)) {
				continue;
			}
			Bytes data = _fs->readFile(full);
			writer.addFile(
				path, data, entryIt->second.mtime, entryIt->second.ver,
				bytesToHex(sha256(data))
			);
		}
		return writer.bytes();
	}

	ApplyResult SyncEngine::applyDelta(const Bytes& payload) {
		ApplyResult result;
		DeltaReader reader(payload);
		DeltaEvent event;
		while (reader.next(event)) {
			if (event.type == DeltaEvent::Type::File) {
				applyFile(event, result);
			} else {
				applyDeletion(event, result);
			}
		}
		if (!result.written.empty() || !result.deleted.empty() || !result.conflicts.empty()) {
			persist();
		}
		return result;
	}

	void SyncEngine::applyFile(const DeltaEvent& event, ApplyResult& result) {
		const std::string& path = event.path;
		std::string full = joinPath(_root, path);
		auto localIt = _index.entries.find(path);

		if (localIt != _index.entries.end() && !localIt->second.deleted) {
			std::string diskSha;
			if (_fs->isFile(full)) {
				diskSha = hashFile(*_fs, full);
			}
			if (!diskSha.empty() && diskSha == event.sha256) {
				// content already matches; adopt the remote history verbatim
				if (localIt->second.ver != event.ver || localIt->second.deleted) {
					_index.entries[path] = FileEntry(
						path, event.sha256, event.mtime, uint32_t(event.data.size()), event.ver
					);
					result.written.push_back(path);
				}
				return;
			}
			Verdict verdict = compareVectors(localIt->second.ver, event.ver);
			if (verdict == Verdict::NEWER) {
				result.rejected.push_back(path);
				return;
			}
			if (verdict == Verdict::EQUAL) {
				// same history, different content: keep ours (conflict noted
				// at manifest time), never silently overwrite
				result.rejected.push_back(path);
				return;
			}
			if (verdict == Verdict::CONFLICT && _fs->exists(full)) {
				std::string preserved = preserveLoser(full, path);
				result.conflicts.push_back({ path, preserved });
			}
		} else if (localIt != _index.entries.end() && localIt->second.deleted) {
			if (compareVectors(localIt->second.ver, event.ver) == Verdict::NEWER) {
				// our tombstone is strictly newer: the file stays deleted
				result.rejected.push_back(path);
				return;
			}
		}

		atomicWrite(full, event.data);
		_index.entries[path] = FileEntry(
			path, event.sha256, event.mtime, uint32_t(event.data.size()), event.ver
		);
		result.written.push_back(path);
	}

	void SyncEngine::applyDeletion(const DeltaEvent& event, ApplyResult& result) {
		const std::string& path = event.path;
		auto localIt = _index.entries.find(path);
		if (localIt == _index.entries.end()) {
			_index.entries[path] = FileEntry(
				path, EMPTY_SHA256, event.mtime, 0, event.ver, true
			);
			result.deleted.push_back(path);
			return;
		}
		if (compareVectors(localIt->second.ver, event.ver) != Verdict::OLDER) {
			// stale or incomparable tombstone: never destroy local content
			result.rejected.push_back(path);
			return;
		}
		std::string full = joinPath(_root, path);
		ensureParentWithinRoot(full);
		if (_fs->exists(full)) {
			_fs->remove(full);
		}
		_index.entries[path] = FileEntry(
			path, EMPTY_SHA256, event.mtime, 0, event.ver, true
		);
		result.deleted.push_back(path);
	}

	std::string SyncEngine::preserveLoser(const std::string& full, const std::string& path) {
		ensureParentWithinRoot(full);
		std::string preserved = conflictName(path, _index.node, timeNow());
		std::string preservedFull = joinPath(_root, preserved);
		_fs->mkdirs(directoryName(preservedFull));
		_fs->rename(full, preservedFull);
		return preserved;
	}

	void SyncEngine::ensureParentWithinRoot(const std::string& full) {
		// walk the components between root and the target: any symlinked
		// directory component would let the operation escape the root
		std::string prefix = _root;
		std::string rel = full.substr(_root.size());
		size_t start = 0;
		while (start < rel.size()) {
			size_t slash = rel.find('/', start);
			if (slash == std::string::npos) {
				// the final component: safe to operate on directly
				break;
			}
			if (slash > start) {
				prefix = joinPath(prefix, rel.substr(start, slash - start));
				if (_fs->isSymlink(prefix)) {
					throw Error("share path escapes the share root: " + full);
				}
			}
			start = slash + 1;
		}
	}

	void SyncEngine::atomicWrite(const std::string& full, const Bytes& data) {
		ensureParentWithinRoot(full);
		std::string directory = directoryName(full);
		_fs->mkdirs(directory);
		std::string stagingDir = joinPath(_root, STAGING_DIR);
		_fs->mkdirs(stagingDir);
		std::string staging = joinPath(stagingDir, bytesToHex(sha256(data)).substr(0, 16));
		_fs->writeFile(staging, data);
		_fs->rename(staging, full);
	}

}
