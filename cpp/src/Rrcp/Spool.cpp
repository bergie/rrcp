/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "Spool.h"

#include <algorithm>
#include <cstring>

#include "Error.h"

namespace Rrcp {

	const char* const Spool::DIRECTORIES[] = {
		"tmp", "tx", "custody", "rx", "seen", "state",
	};
	const size_t Spool::DIRECTORIES_COUNT =
		sizeof(Spool::DIRECTORIES) / sizeof(Spool::DIRECTORIES[0]);

	const char* const Spool::QUEUES[] = { "tx", "custody", "rx" };
	const size_t Spool::QUEUES_COUNT = sizeof(Spool::QUEUES) / sizeof(Spool::QUEUES[0]);

	bool isValidSeenMarker(const std::string& marker) {
		auto isLowerHexRun = [&marker](size_t offset, size_t length) {
			if (marker.size() < offset + length) {
				return false;
			}
			for (size_t i = offset; i < offset + length; i++) {
				char ch = marker[i];
				if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) {
					return false;
				}
			}
			return true;
		};
		if (marker.size() == 64 && isLowerHexRun(0, 64)) {
			return true;
		}
		// <src>-<id>: 32-hex, '-', 8-hex.
		return marker.size() == 41 && isLowerHexRun(0, 32) && marker[32] == '-' &&
		       isLowerHexRun(33, 8);
	}

	namespace {

		bool endsWith(const std::string& text, const char* suffix) {
			size_t length = std::strlen(suffix);
			return text.size() >= length && text.compare(text.size() - length, length, suffix) == 0;
		}

		bool isQueue(const std::string& queue) {
			for (size_t i = 0; i < Spool::QUEUES_COUNT; i++) {
				if (queue == Spool::QUEUES[i]) {
					return true;
				}
			}
			return false;
		}

		bool isDirectory(const std::string& name) {
			for (size_t i = 0; i < Spool::DIRECTORIES_COUNT; i++) {
				if (name == Spool::DIRECTORIES[i]) {
					return true;
				}
			}
			return false;
		}

	}

	Spool::Spool(FileSystem* fs, const std::string& root)
		: _fs(fs), _root(root) {
		for (size_t i = 0; i < DIRECTORIES_COUNT; i++) {
			_fs->mkdirs(joinPath(_root, DIRECTORIES[i]));
		}
	}

	std::string Spool::dir(const std::string& name) const {
		if (!isDirectory(name)) {
			throw Error("unknown spool directory: " + name);
		}
		return joinPath(_root, name);
	}

	std::string Spool::stage(const std::string& filename, const Bytes& data) {
		std::string staging = joinPath(dir("tmp"), filename);
		_fs->writeFile(staging, data);
		return staging;
	}

	std::string Spool::enqueue(const Envelope& envelope) {
		std::string destination = joinPath(dir("tx"), envelope.filename());
		if (_fs->exists(destination)) {
			throw Error("job already queued: " + envelope.filename());
		}
		std::string staging = stage(envelope.filename(), envelope.serialize());
		_fs->rename(staging, destination);
		_fs->fsyncDir(dir("tx"));
		return destination;
	}

	std::vector<std::pair<Envelope, std::string>> Spool::jobs(const std::string& queue) {
		if (!isQueue(queue)) {
			throw Error("not a job queue: " + queue);
		}
		std::string directory = dir(queue);
		std::vector<std::string> names = _fs->listDir(directory);
		std::sort(names.begin(), names.end());
		std::vector<std::pair<Envelope, std::string>> out;
		for (const std::string& name : names) {
			if (!endsWith(name, ".rrcp")) {
				continue;
			}
			std::string path = joinPath(directory, name);
			out.emplace_back(parseEnvelope(_fs->readFile(path)), path);
		}
		return out;
	}

	std::vector<Envelope> Spool::purgeExpired(uint32_t now) {
		std::vector<Envelope> expired;
		for (auto& job : jobs("tx")) {
			if (job.first.expired(now)) {
				_fs->remove(job.second);
				expired.push_back(job.first);
			}
		}
		if (!expired.empty()) {
			_fs->fsyncDir(dir("tx"));
		}
		return expired;
	}

	std::string Spool::toCustody(const Envelope& envelope) {
		std::string source = joinPath(dir("tx"), envelope.filename());
		if (!_fs->exists(source)) {
			throw Error("no such tx/ job: " + envelope.filename());
		}
		std::string destination = joinPath(dir("custody"), envelope.filename());
		_fs->rename(source, destination);
		_fs->fsyncDir(dir("custody"));
		return destination;
	}

	std::string Spool::retryFromCustody(const Envelope& envelope) {
		std::string source = joinPath(dir("custody"), envelope.filename());
		if (!_fs->exists(source)) {
			throw Error("no such custody/ job: " + envelope.filename());
		}
		Bytes data = _fs->readFile(source);
		Envelope parsed = parseEnvelope(data);
		std::string destination = joinPath(dir("tx"), parsed.filename());
		if (_fs->exists(destination)) {
			return destination;
		}
		std::string staging = stage(parsed.filename(), data);
		_fs->rename(staging, destination);
		_fs->fsyncDir(dir("tx"));
		return destination;
	}

	std::vector<std::string> Spool::clearCustody(const std::vector<std::string>& jobIds) {
		std::vector<std::string> wanted(jobIds);
		std::sort(wanted.begin(), wanted.end());
		std::vector<std::string> removed;
		for (auto& job : jobs("custody")) {
			if (std::binary_search(wanted.begin(), wanted.end(), job.first.id())) {
				_fs->remove(job.second);
				removed.push_back(job.first.id());
			}
		}
		if (!removed.empty()) {
			_fs->fsyncDir(dir("custody"));
		}
		return removed;
	}

	std::vector<Envelope> Spool::retryStaleCustody(uint32_t now, uint32_t timeout) {
		std::string directory = dir("custody");
		std::vector<std::string> names = _fs->listDir(directory);
		std::sort(names.begin(), names.end());
		std::vector<Envelope> retried;
		for (const std::string& name : names) {
			if (!endsWith(name, ".rrcp")) {
				continue;
			}
			std::string path = joinPath(directory, name);
			time_t age;
			try {
				age = now - _fs->mtime(path);
			} catch (const Error&) {
				continue;
			}
			if (age <= (time_t)timeout) {
				continue;
			}
			Envelope envelope = parseEnvelope(_fs->readFile(path));
			retryFromCustody(envelope);
			retried.push_back(envelope);
		}
		return retried;
	}

	bool Spool::hasSeen(const std::string& marker) {
		if (!isValidSeenMarker(marker)) {
			throw Error("malformed seen/ marker: " + marker);
		}
		return _fs->exists(joinPath(dir("seen"), marker));
	}

	Envelope Spool::receive(const Bytes& data) {
		if (data.size() > MAX_ENVELOPE_BYTES) {
			throw Error("envelope exceeds ingest bound: " + std::to_string(data.size()) + " bytes");
		}
		Envelope envelope = parseEnvelope(data);
		std::string staging = stage(envelope.filename(), data);
		std::string destination = joinPath(dir("rx"), envelope.filename());
		_fs->rename(staging, destination);
		_fs->fsyncDir(dir("rx"));
		return envelope;
	}

	std::string Spool::markSeen(const std::string& marker) {
		if (!isValidSeenMarker(marker)) {
			throw Error("malformed seen/ marker: " + marker);
		}
		std::string path = joinPath(dir("seen"), marker);
		_fs->appendFile(path, Bytes());
		return path;
	}

	std::vector<std::string> Spool::pruneSeen(time_t now, time_t horizon) {
		std::string seenDir = dir("seen");
		std::vector<std::string> names = _fs->listDir(seenDir);
		std::sort(names.begin(), names.end());
		std::vector<std::string> expired;
		for (const std::string& name : names) {
			std::string path = joinPath(seenDir, name);
			time_t marker_time;
			try {
				marker_time = _fs->mtime(path);
			} catch (const Error&) {
				continue;
			}
			if (now - marker_time > horizon) {
				_fs->remove(path);
				expired.push_back(name);
			}
		}
		return expired;
	}

}
