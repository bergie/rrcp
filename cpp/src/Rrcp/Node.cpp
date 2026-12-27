/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "Node.h"

#include <cstdio>

namespace Rrcp {

	std::map<std::string, std::string> resolveShareCaps(
		const std::vector<std::string>& globalCaps,
		const std::vector<std::string>& shareCaps,
		const std::string& share
	) {
		ParsedCaps global = parseCaps(globalCaps);
		std::map<std::string, std::string> caps;
		auto labeled = global.labeled.find(share);
		if (labeled != global.labeled.end()) {
			caps = labeled->second;
		}
		for (const auto& entry : global.unlabeled) {
			if (!caps.count(entry.first)) {
				caps[entry.first] = entry.second;
			}
		}
		ParsedCaps own = parseCaps(shareCaps);
		for (const auto& entry : own.unlabeled) {
			caps[entry.first] = entry.second;
		}
		for (const auto& item : own.labeled) {
			if (item.first != share) {
				throw Error(
					"share '" + share + "' carries a cap labeled for share '" + item.first + "'"
				);
			}
			for (const auto& entry : item.second) {
				caps[entry.first] = entry.second;
			}
		}
		return caps;
	}

	namespace {

		uint32_t clockNow(int64_t now) {
			return now >= 0 ? uint32_t(now) : uint32_t(RNS::Utilities::OS::time());
		}

		// True when an established link already serves *peerHex* — the dial
		// loop skips peers that are up. A link to an unrelated destination
		// (a gateway, another share's peer) must not starve a pending dial,
		// matching the drain's per-destination job offering.
		bool linkedTo(Transport& transport, const std::string& peerHex) {
			for (RNS::Link& link : transport.links) {
				RNS::Bytes remote = transport.remoteDestinationHash(link);
				if (!remote.empty() && remote.toHex() == peerHex) {
					return true;
				}
			}
			return false;
		}

	}

	Node::Node(RNS::Identity& identity, RNS::Reticulum& reticulum, FileSystem* fs, const NodeOptions& options)
		: _identityHash(bytesFromRns(identity.hash())),
		_fs(fs),
		_options(options)
	{
		if (options.shares.empty()) {
			throw Error("a node mounts at least one share");
		}
		if (!options.peer.empty() && !isLowerHex(options.peer, 32)) {
			throw Error("malformed global peer hash: " + options.peer);
		}
		// Python daemon parity: unlabeled tokens are only accepted when a
		// single share is mounted — with several shares they would be
		// ambiguous (docs/file-sync.md §named shares). Mint mode ignores
		// the provisioned tokens (the owner mints), so they are not checked.
		if (options.ownerPrivateKey.empty()) {
			ParsedCaps parsed = parseCaps(options.caps);
			if (options.shares.size() > 1 && !parsed.unlabeled.empty()) {
				throw Error(
					"unlabeled cap provisions require a single mounted share; "
					"label them per share (share/relation=TOKEN)"
				);
			}
		}

		_spool = std::unique_ptr<Spool>(new Spool(fs, options.spoolRoot));

		Bytes ownerPublicKey = options.ownerPublicKey;
		Bytes ownerHash = ownerHashFromPublicKey(ownerPublicKey);
		Bytes ownerEdPub(ownerPublicKey.begin() + 32, ownerPublicKey.end());

		for (const ShareConfig& share : options.shares) {
			if (share.name.empty() || !isValidNodeName(share.name)) {
				throw Error("malformed share name: '" + share.name + "'");
			}
			if (_mounts.count(share.name)) {
				throw Error("duplicate share: " + share.name);
			}
			if (share.root.empty()) {
				throw Error("share '" + share.name + "' is missing root");
			}
			std::string peer = !share.peer.empty() ? share.peer : options.peer;
			if (!peer.empty() && !isLowerHex(peer, 32)) {
				throw Error("share '" + share.name + "' has a malformed peer hash");
			}
			uint32_t maxFileBytes =
				share.maxFileBytes != 0 ? share.maxFileBytes : options.maxFileBytes;
			const std::vector<std::string>& ignore =
				!share.ignore.empty() ? share.ignore : options.ignore;

			// Load or create the share's §6.1 index (mirror of the Python
			// _build_engine): the persisted header records the saving node's
			// name; this node's own counter key must be its own node name.
			// Each share keeps its own state/sync-<share>.ndb.
			std::string indexDir = joinPath(joinPath(options.spoolRoot, "state"), "");
			std::string indexPath = joinPath(indexDir, "sync-" + share.name + ".ndb");
			std::unique_ptr<SyncIndex> index;
			if (_fs->isFile(indexPath)) {
				index = std::unique_ptr<SyncIndex>(
					new SyncIndex(SyncIndex::parse(_fs->readFile(indexPath)))
				);
				index->node = options.nodeName;
			} else {
				index = std::unique_ptr<SyncIndex>(new SyncIndex(
					share.name, share.root, options.nodeName,
					0, maxFileBytes, ignore
				));
			}
			if (maxFileBytes != 65536) {
				// explicit policy wins over the persisted header, and the next
				// persist() records the override
				index->max_file_bytes = maxFileBytes;
			}
			std::unique_ptr<SyncEngine> engine(
				new SyncEngine(*index, share.root, fs, options.now, indexPath)
			);
			_indexes[share.name] = std::move(index);
			_engines[share.name] = std::move(engine);

			CapMinter* minter = nullptr;
			if (!options.ownerPrivateKey.empty()) {
				// mint mode: the Ed25519 half signs grants; ownerPublicKey is
				// the full 64-byte RNS public key matching the private half
				std::unique_ptr<ShareAuthority> authority(new ShareAuthority(
					share.name, options.ownerPrivateKey, ownerHash, options.salt
				));
				minter = authority.get();
				_authorities[share.name] = std::move(authority);
			} else {
				// provision mode: fail fast on tokens that don't grant this
				// node; per-share tokens override the global ones per relation
				std::map<std::string, std::string> caps =
					resolveShareCaps(options.caps, share.caps, share.name);
				std::unique_ptr<ProvisionedCaps> provisioned(new ProvisionedCaps(
					ownerHash, options.salt, ownerEdPub, _identityHash, share.name, caps
				));
				minter = provisioned.get();
				_provisioned[share.name] = std::move(provisioned);
			}
			_mounts[share.name] = ShareMount{_engines[share.name].get(), minter, peer};
		}

		_policy = std::unique_ptr<SharePolicy>(
			new SharePolicy(ownerHash, options.salt, ownerEdPub)
		);
		_contentStore = std::unique_ptr<ContentStore>(new ContentStore(
			fs,
			options.contentRoot.empty() ? joinPath(options.spoolRoot, "content") : options.contentRoot,
			options.now
		));
		_handlers = buildHandlers(
			_mounts, *_spool, bytesToHex(_identityHash), DEFAULT_TTL, options.now,
			_contentStore.get(), options.fetchInbox
		);
		_dispatcher = std::unique_ptr<Dispatcher>(
			new Dispatcher(_spool.get(), _policy.get(), _handlers, options.now)
		);
		_transport = std::unique_ptr<Transport>(
			new Transport(identity, _spool.get(), _dispatcher.get(), reticulum,
				options.maxGrade, options.maxBytes, CUSTODY_RETRY_SECONDS, options.now)
		);
		_destinationHash = _transport->destinationHash().toHex();
	}

	const ShareMount* Node::mount(const std::string& share) const {
		auto entry = _mounts.find(share);
		return entry == _mounts.end() ? nullptr : &entry->second;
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
		if (now >= _nextConnect) {
			// one dial per cycle; connects self-heal over successive cycles.
			// The dial targets the first share peer without an established
			// link (per-share peers ride the same schedule) and is not
			// blocked by links to unrelated destinations.
			for (const auto& entry : _mounts) {
				const std::string& peer = entry.second.peer;
				if (peer.empty() || linkedTo(*_transport, peer)) {
					continue;
				}
				try {
					RNS::Bytes peerHash;
					peerHash.assignHex(peer.c_str());
					_transport->connect(peerHash);
				} catch (const Error&) {
				}
				_nextConnect = now + _options.connectInterval;
				break;
			}
		}
		if (!_transport->links.empty() && now >= _nextScan) {
			// scan every share and enqueue proactive jobs toward each
			// share's peer (§4.1 push); jobs for peers without a link ride
			// the spool until their link comes up
			for (auto& entry : _mounts) {
				const std::string& share = entry.first;
				ShareMount& mount = entry.second;
				ScanResult result = mount.engine->scan();
				if (!result.changed.empty() && !mount.peer.empty()) {
					Bytes payload = mount.engine->buildPushDelta(result.changed);
					if (!payload.empty()) {
						deltaEnvelope(*_spool, *mount.authority,
							bytesToHex(_identityHash), mount.peer, share, payload,
							DEFAULT_TTL, _options.now);
					}
				}
				if (!mount.peer.empty()) {
					// a periodic manifest keeps both sides discovering one-sided
					// changes even without local edits; each carries fresh
					// base_seq/new_seq args so §5 replay dedup never swallows it.
					// A read-only mount (no provisioned write cap) cannot mint
					// the manifest's cap; skipping keeps the daemon alive —
					// discovery for such mounts is the writer's job
					try {
						_spool->enqueue(manifestEnvelope(*mount.engine, *mount.authority,
							bytesToHex(_identityHash), mount.peer, DEFAULT_TTL, _options.now));
					} catch (const MissingCapError&) {
					}
				}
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
