/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * The rrcpd-equivalent node — spool scheduler, transport daemon, and
 * execution dispatcher wired from one options struct (SPEC.md §5, §6.2;
 * mirrors python/rrcp/cli.py build_node + run_daemon).
 *
 * Pump model: the caller drives RNS::Reticulum::loop() and calls
 * runOnce() on its interval; the Node keeps its own monotonic schedules
 * (announce, seen prune, peer dial, scan) and drains established links.
 * One Node per process — the RNS callback trampolines are single-flight
 * (see Transport).
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#pragma once

#include <map>

#include <memory>

#include <string>

#include <vector>

#include "Auth.h"
#include "Content.h"
#include "Dispatcher.h"
#include "Handlers.h"
#include "Spool.h"
#include "Sync/Engine.h"
#include "Transport.h"

namespace Rrcp {

	// One §6 named share to mount: the per-share entry of NodeOptions::shares
	// — the daemon's ``[share:NAME]`` config section (python/rrcp/cli.py
	// parse_share_config parity). One node keeps one identity, one transport
	// destination, and one spool; every share mounts into the same §6.2
	// handler map. Fields left empty or zero inherit the NodeOptions
	// defaults.
	struct ShareConfig {
		// the Dacar object label behind rrcp:sync:<name> (a §6 slug)
		std::string name;
		// the synced folder — required
		std::string root;
		// proactive peer destination hash hex (§4.1), or "" for the global
		// NodeOptions::peer
		std::string peer;
		// 0 for the global NodeOptions::maxFileBytes
		uint32_t maxFileBytes = 0;
		// §6.1 ignore patterns; non-empty replaces the global list
		std::vector<std::string> ignore;
		// provisioned tokens for this share (``relation=TOKEN``, or
		// ``share/relation=TOKEN`` labeled for this share), overriding the
		// global caps for the relations they name; mint mode ignores them
		std::vector<std::string> caps;
	};

	// Merge provision tokens for one share: the global tokens (share-labeled
	// entries for *share* first, unlabeled filling the relations they don't
	// name) overlaid by the share's own tokens, which win per relation — the
	// daemon's per-share caps > global defaults precedence
	// (python/rrcp/cli.py build_authorities parity). A per-share token
	// labeled for a different share is a configuration error. Throws
	// Rrcp::Error on malformed provisions. Exposed for tests.
	std::map<std::string, std::string> resolveShareCaps(
		const std::vector<std::string>& globalCaps,
		const std::vector<std::string>& shareCaps,
		const std::string& share
	);

	// Everything the daemon needs, in one struct — the CLI parsing stays
	// with the executable, the library stays embeddable.
	struct NodeOptions {
		std::string spoolRoot;

		// the share set to mount — at least one entry (the daemon's
		// ``[share:NAME]`` sections; several folders sync over one
		// identity, one destination, and one spool)
		std::vector<ShareConfig> shares;

		// this node's name in version vectors (the rrcpd --node argument)
		std::string nodeName;
		// default share policy for entries that don't set their own
		uint32_t maxFileBytes = 65536;
		std::vector<std::string> ignore;
		// global proactive peer (the --peer flag); a per-share peer wins
		std::string peer;

		// Provisioning: either the owner's Ed25519 private key (32 bytes,
		// this node mints its own grants) or provisioned --cap tokens
		// (ownerPublicKey then carries the full 64-byte RNS public key).
		Bytes ownerPrivateKey;
		Bytes ownerPublicKey;
		Bytes salt;
		// global provision tokens; entries may be share-labeled
		// (notes/write=TOKEN) to grant one share only — unlabeled tokens
		// require a single mounted share, as in the reference daemons
		std::vector<std::string> caps;

		// Content-sync receiver root (profiles/content-sync.md §1). Empty
		// means ``<spoolRoot>/content`` — the receiver is wired by default,
		// matching the reference daemons; set it to override the location.
		std::string contentRoot;

		// The §4.3 content-fetch job inbox (the gateway's
		// ``spool/out/fetch/``): empty leaves the content-fetch receiver
		// unregistered — the dispatcher answers unknown-cmd.
		std::string fetchInbox;

		std::string maxGrade = "z";
		int64_t maxBytes = -1;

		// -1 means wall clock; tests pin the clock for determinism.
		int64_t now = -1;

		// Daemon-loop intervals (seconds of monotonic time). Announces are
		// rate-limited by receivers: re-announcing on the dial interval (5s)
		// hammers every receiver's announce rate table until announces are
		// rate-blocked and paths expire unrefreshed. Five minutes matches
		// RNS path lifetimes (hours) with ample refresh coverage.
		double announceInterval = 300.0;
		double scanInterval = 30.0;
		double connectInterval = 5.0;
	};

	class Node {
		public:
			Node(RNS::Identity& identity, RNS::Reticulum& reticulum, FileSystem* fs, const NodeOptions& options);

			const std::string& destinationHash() const { return _destinationHash; }

			// The mounted shares: name -> ShareMount. The §6.2 handlers
			// route over this map — an unknown share is rejected — and
			// hosts that add dispatcher handlers beyond the built-in set
			// (the §9 ``cmd=lxm`` paper handler) bind to the same state.
			const std::map<std::string, ShareMount>& mounts() const { return _mounts; }

			// The mounted share's wiring, or nullptr when unmounted.
			const ShareMount* mount(const std::string& share) const;

			Spool& spool() { return *_spool; }
			Transport& transport() { return *_transport; }
			Dispatcher& dispatcher() { return *_dispatcher; }

			// The replicated share policy the dispatcher authorizes against.
			// Hosts that add dispatcher handlers beyond the built-in set (the
			// §9 ``cmd=lxm`` paper handler) bind to this same state, so
			// policy deltas land where the allowlist evaluates.
			SharePolicy& policy() { return *_policy; }

			// One daemon iteration: announce, prune seen, dial the first
			// peer without an established link, scan + enqueue proactive
			// jobs for every share toward its peer, drain established
			// links, retry stale custody. Call from the pump loop.
			void runOnce();

		private:
			std::string _destinationHash;
			Bytes _identityHash;
			FileSystem* _fs;
			std::unique_ptr<Spool> _spool;
			// per-share state, one entry per mounted share; the engines
			// reference their indexes, and the mounts reference the engines
			// and minters (node-based maps keep the references stable)
			std::map<std::string, std::unique_ptr<SyncIndex>> _indexes;
			std::map<std::string, std::unique_ptr<SyncEngine>> _engines;
			std::map<std::string, std::unique_ptr<ShareAuthority>> _authorities;
			std::map<std::string, std::unique_ptr<ProvisionedCaps>> _provisioned;
			std::map<std::string, ShareMount> _mounts;
			std::unique_ptr<SharePolicy> _policy;
			std::map<std::string, Handler> _handlers;
			std::unique_ptr<ContentStore> _contentStore;
			std::unique_ptr<Dispatcher> _dispatcher;
			std::unique_ptr<Transport> _transport;

			double _nextAnnounce = 0.0;
			double _nextSeenPrune = 0.0;
			double _nextConnect = 0.0;
			double _nextScan = 0.0;
			NodeOptions _options;
	};

}
