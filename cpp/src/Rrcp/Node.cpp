/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "Node.h"

#include <cstdio>

namespace Rrcp {

	namespace {

		uint32_t clockNow(int64_t now) {
			return now >= 0 ? uint32_t(now) : uint32_t(RNS::Utilities::OS::time());
		}

	}

	Node::Node(RNS::Identity& identity, RNS::Reticulum& reticulum, FileSystem* fs, const NodeOptions& options)
		: _identityHash(bytesFromRns(identity.hash())),
		_fs(fs),
		_options(options)
	{
		_share = options.share;

		_spool = std::unique_ptr<Spool>(new Spool(fs, options.spoolRoot));

		// Load or create the share's §6.1 index (mirror of the Python
		// _build_engine): the persisted header records the saving node's
		// name; this node's own counter key must be its own node name.
		std::string indexDir = joinPath(joinPath(options.spoolRoot, "state"), "");
		std::string indexPath = joinPath(indexDir, "sync-" + options.share + ".ndb");
		if (_fs->isFile(indexPath)) {
			_index = std::unique_ptr<SyncIndex>(
				new SyncIndex(SyncIndex::parse(_fs->readFile(indexPath)))
			);
			_index->node = options.nodeName;
		} else {
			_index = std::unique_ptr<SyncIndex>(new SyncIndex(
				options.share, options.shareRoot, options.nodeName,
				0, options.maxFileBytes, options.ignore
			));
		}
		if (options.maxFileBytes != 65536) {
			// explicit policy wins over the persisted header, and the next
			// persist() records the override
			_index->max_file_bytes = options.maxFileBytes;
		}
		_engine = std::unique_ptr<SyncEngine>(
			new SyncEngine(*_index, options.shareRoot, fs, options.now, indexPath)
		);

		Bytes ownerPublicKey = options.ownerPublicKey;
		Bytes ownerHash = ownerHashFromPublicKey(ownerPublicKey);
		Bytes ownerEdPub(ownerPublicKey.begin() + 32, ownerPublicKey.end());

		if (!options.ownerPrivateKey.empty()) {
			// mint mode: the Ed25519 half signs grants; ownerPublicKey is
			// the full 64-byte RNS public key matching the private half
			_authority = std::unique_ptr<ShareAuthority>(new ShareAuthority(
				options.share, options.ownerPrivateKey, ownerHash, options.salt
			));
		} else {
			// provision mode: fail fast on tokens that don't grant this node
			ParsedCaps parsed = parseCaps(options.caps);
			std::map<std::string, std::string> caps;
			if (parsed.labeled.count(options.share)) {
				caps = parsed.labeled.at(options.share);
			}
			if (!parsed.unlabeled.empty()) {
				for (const auto& entry : parsed.unlabeled) {
					if (!caps.count(entry.first)) {
						caps[entry.first] = entry.second;
					}
				}
			}
			_provisioned = std::unique_ptr<ProvisionedCaps>(new ProvisionedCaps(
				ownerHash, options.salt, ownerEdPub, _identityHash, options.share, caps
			));
		}

		_mounts[options.share] = ShareMount{
			_engine.get(),
			_authority ? (CapMinter*)_authority.get() : (CapMinter*)_provisioned.get(),
			options.peer,
		};
		_policy = std::unique_ptr<SharePolicy>(
			new SharePolicy(ownerHash, options.salt, ownerEdPub)
		);
		_handlers = buildHandlers(_mounts, *_spool, bytesToHex(_identityHash), DEFAULT_TTL, options.now);
		_dispatcher = std::unique_ptr<Dispatcher>(
			new Dispatcher(_spool.get(), _policy.get(), _handlers, options.now)
		);
		_transport = std::unique_ptr<Transport>(
			new Transport(identity, _spool.get(), _dispatcher.get(), reticulum,
				options.maxGrade, options.maxBytes, CUSTODY_RETRY_SECONDS, options.now)
		);
		_destinationHash = _transport->destinationHash().toHex();
	}

	void Node::runOnce() {
		double now = RNS::Utilities::OS::time();
		if (now >= _nextAnnounce) {
			_transport->announce();
			_nextAnnounce = now + _options.announceInterval;
		}
		if (now >= _nextSeenPrune) {
			_spool->pruneSeen(clockNow(_options.now));
			_nextSeenPrune = now + 3600.0;
		}
		if (now >= _nextConnect && _transport->links.empty() && !_options.peer.empty()) {
			try {
				RNS::Bytes peerHash;
				peerHash.assignHex(_options.peer.c_str());
				_transport->connect(peerHash);
			} catch (const Error&) {
				// one dial per cycle; connects self-heal
			}
			_nextConnect = now + _options.connectInterval;
		}
		if (!_transport->links.empty() && now >= _nextScan) {
			// scan and enqueue proactive jobs toward the peer (§4.1 push)
			ScanResult result = _engine->scan();
			bool changed = !result.changed.empty();
			if (changed && !_options.peer.empty()) {
				Bytes payload = _engine->buildPushDelta(result.changed);
				if (!payload.empty()) {
					deltaEnvelope(*_spool, *_mounts.at(_share).authority,
						bytesToHex(_identityHash), _options.peer, _share, payload,
						DEFAULT_TTL, _options.now);
				}
			}
			if (!_options.peer.empty()) {
				// a periodic manifest keeps both sides discovering one-sided
				// changes even without local edits; each carries fresh
				// base_seq/new_seq args so §5 replay dedup never swallows it
				_spool->enqueue(manifestEnvelope(*_engine, *_mounts.at(_share).authority,
					bytesToHex(_identityHash), _options.peer, DEFAULT_TTL, _options.now));
			}
			_nextScan = now + _options.scanInterval;
		}
		for (RNS::Link& link : _transport->links) {
			_transport->drain(link);
		}
		// custody jobs unacknowledged past the retry timeout ride the next
		// drain again (§4.2); no link is needed to requeue them
		_transport->retryCustody();
	}

}
