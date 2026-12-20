/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "Sneakernet.h"

#include <algorithm>

#include <ctime>

#include "Grades.h"
#include "Sha256.h"
#include "Sync/Index.h"

namespace Rrcp {

	namespace {

		bool endsWith(const std::string& text, const std::string& suffix) {
			return text.size() >= suffix.size() &&
			       text.compare(text.size() - suffix.size(), suffix.size(), suffix) == 0;
		}

		bool isHex64(const std::string& text) {
			return isLowerHex(text, 64);
		}

	}

	bool isValidLedgerMarker(const std::string& digest) {
		return isHex64(digest);
	}

	std::string sneakernetInDir(const std::string& mount) {
		return joinPath(joinPath(mount, "rrcp"), "in");
	}

	std::string sneakernetStagingDir(const std::string& mount) {
		return joinPath(joinPath(mount, "rrcp"), "tmp");
	}

	std::string sneakernetLedgerDir(const std::string& mount) {
		return joinPath(joinPath(mount, "rrcp"), "delivered");
	}

	void ensureMedia(FileSystem& fs, const std::string& mount) {
		fs.mkdirs(sneakernetInDir(mount));
		fs.mkdirs(sneakernetStagingDir(mount));
		fs.mkdirs(sneakernetLedgerDir(mount));
	}

	bool ledgerHas(FileSystem& fs, const std::string& mount, const std::string& digest) {
		if (!isValidLedgerMarker(digest)) {
			throw Error("malformed ledger marker: " + digest);
		}
		return fs.exists(joinPath(sneakernetLedgerDir(mount), digest));
	}

	void ledgerMark(FileSystem& fs, const std::string& mount, const std::string& digest) {
		if (!isValidLedgerMarker(digest)) {
			throw Error("malformed ledger marker: " + digest);
		}
		std::string path = joinPath(sneakernetLedgerDir(mount), digest);
		if (!fs.exists(path)) {
			fs.appendFile(path, Bytes());
		}
	}

	std::vector<std::string> ledgerPrune(
		FileSystem& fs, const std::string& mount, int64_t now, time_t horizon
	) {
		std::vector<std::string> removed;
		std::string directory = sneakernetLedgerDir(mount);
		std::vector<std::string> names = fs.listDir(directory);
		std::sort(names.begin(), names.end());
		for (const auto& name : names) {
			std::string path = joinPath(directory, name);
			time_t modified;
			try {
				modified = fs.mtime(path);
			} catch (const Error&) {
				continue;
			}
			if (now - (int64_t)modified > (int64_t)horizon) {
				fs.remove(path);
				removed.push_back(name);
			}
		}
		return removed;
	}

	Exchange::Exchange(
		Spool& spool,
		Dispatcher* dispatcher,
		const std::vector<std::string>& selfHashes,
		const std::string& maxGrade,
		int64_t maxBytes,
		int64_t now
	) : _spool(&spool),
		_dispatcher(dispatcher),
		_maxGrade(maxGrade),
		_maxBytes(maxBytes),
		_now(now)
	{
		for (const auto& hash : selfHashes) {
			_selfHashes.insert(hash);
		}
		_fs = spool.fs();
	}

	std::pair<UnloadResult, LoadResult> Exchange::sync(const std::string& mount, uint32_t etaSeconds) {
		UnloadResult unloaded = unload(mount);
		LoadResult loaded = load(mount, etaSeconds);
		return { unloaded, loaded };
	}

	UnloadResult Exchange::unload(const std::string& mount) {
		ensureMedia(*_fs, mount);
		uint32_t now = _now >= 0 ? uint32_t(_now) : uint32_t(time(nullptr));
		std::string directory = sneakernetInDir(mount);
		UnloadResult result;
		std::vector<std::string> names = _fs->listDir(directory);
		std::sort(names.begin(), names.end());
		for (const auto& name : names) {
			if (!endsWith(name, ".rrcp")) {
				continue;
			}
			std::string path = joinPath(directory, name);
			Bytes data;
			try {
				data = _fs->readFile(path);
			} catch (const Error&) {
				continue;
			}
			if (data.size() > MAX_ENVELOPE_BYTES) {
				// oversized junk can only arrive by physical media; the
				// dispatcher consumes the same way once in rx/ (§4.3)
				_fs->remove(path);
				result.junk++;
				continue;
			}
			Envelope envelope;
			bool parsed = false;
			try {
				envelope = parseEnvelope(data);
				parsed = true;
			} catch (const Error&) {
				parsed = false;
			}
			if (!parsed) {
				_fs->remove(path);
				result.junk++;
				continue;
			}
			if (envelope.expired(now)) {
				// §3.1: any node holding a job past created + ttl MUST
				// delete it — the mounted media counts as held
				_fs->remove(path);
				result.expired++;
				continue;
			}
			if (!_selfHashes.count(envelope.fields.at("dst"))) {
				// addressed to a later hop on a multi-drop route
				result.carried.push_back(envelope.id());
				continue;
			}
			try {
				_spool->receive(data);
			} catch (const Error&) {
				// payload digest failure: a corrupted copy is worthless,
				// consume it so the stick does not carry it forever
				_fs->remove(path);
				result.junk++;
				continue;
			}
			ledgerMark(*_fs, mount, bytesToHex(sha256(data)));
			_fs->remove(path);
			result.ingested.push_back(envelope.id());
		}
		if (_dispatcher != nullptr) {
			result.receipts = _dispatcher->processRx("sneakernet");
		}
		return result;
	}

	LoadResult Exchange::load(const std::string& mount, uint32_t etaSeconds) {
		ensureMedia(*_fs, mount);
		uint32_t now = _now >= 0 ? uint32_t(_now) : uint32_t(time(nullptr));
		LoadResult result;
		std::vector<Envelope> expiredFromTx = _spool->purgeExpired(now);
		result.expired += expiredFromTx.size();
		ledgerPrune(*_fs, mount, now);
		result.expired += gcMedia(mount, now);
		std::string directory = sneakernetInDir(mount);
		int64_t budget = _maxBytes;
		for (const auto& job : _spool->jobs("tx")) {
			const Envelope& envelope = job.first;
			const std::string& path = job.second;
			if (_selfHashes.count(envelope.fields.at("dst"))) {
				continue;
			}
			if (!isGradeEligible(envelope.grade(), _maxGrade)) {
				result.skippedGrade++;
				continue;
			}
			if (envelope.expired(now + etaSeconds)) {
				result.skippedEta++;
				continue;
			}
			Bytes data;
			try {
				data = _fs->readFile(path);
			} catch (const Error&) {
				continue;
			}
			std::string digest = bytesToHex(sha256(data));
			if (ledgerHas(*_fs, mount, digest)) {
				// the recipient already took this job on an earlier trip
				result.skippedLedger++;
				continue;
			}
			if (budget >= 0 && (int64_t)data.size() > budget) {
				result.skippedBudget++;
				continue;
			}
			std::string staging = joinPath(sneakernetStagingDir(mount), envelope.filename());
			_fs->writeFile(staging, data);
			_fs->rename(staging, joinPath(directory, envelope.filename()));
			if (budget >= 0) {
				budget -= (int64_t)data.size();
			}
			if (envelope.hasFlag("custody")) {
				// keep the local copy until the CCS walks back (§4.2)
				_spool->toCustody(envelope);
				result.custody.push_back(envelope.id());
			} else {
				_fs->remove(path);
			}
			result.loaded.push_back(envelope.id());
		}
		return result;
	}

	size_t Exchange::gcMedia(const std::string& mount, uint32_t now) {
		// delete expired envelopes riding the media
		std::string directory = sneakernetInDir(mount);
		size_t expired = 0;
		std::vector<std::string> names = _fs->listDir(directory);
		std::sort(names.begin(), names.end());
		for (const auto& name : names) {
			if (!endsWith(name, ".rrcp")) {
				continue;
			}
			std::string path = joinPath(directory, name);
			Envelope envelope;
			try {
				envelope = parseEnvelope(_fs->readFile(path));
			} catch (const Error&) {
				continue;
			}
			if (envelope.expired(now)) {
				_fs->remove(path);
				expired++;
			}
		}
		return expired;
	}

}
