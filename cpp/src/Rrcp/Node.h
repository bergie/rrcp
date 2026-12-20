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

#include "Auth.h"
#include "Dispatcher.h"
#include "Handlers.h"
#include "Spool.h"
#include "Sync/Engine.h"
#include "Transport.h"

namespace Rrcp {

	// Everything the daemon needs, in one struct — the CLI parsing stays
	// with the executable, the library stays embeddable.
	struct NodeOptions {
		std::string spoolRoot;

		// one-share shorthand (multi-share configs are a daemon concern;
		// the embedded MCU tier mounts one share)
		std::string share;
		std::string shareRoot;
		// this node's name in version vectors (the rrcpd --node argument)
		std::string nodeName;
		uint32_t maxFileBytes = 65536;
		std::vector<std::string> ignore;

		// Provisioning: either the owner's Ed25519 private key (32 bytes,
		// this node mints its own grants) or provisioned --cap tokens
		// (ownerPublicKey then carries the full 64-byte RNS public key).
		Bytes ownerPrivateKey;
		Bytes ownerPublicKey;
		Bytes salt;
		std::vector<std::string> caps;

		// Proactive peer: the transport destination hash hex, or empty
		// for a passive node.
		std::string peer;

		std::string maxGrade = "z";
		int64_t maxBytes = -1;

		// -1 means wall clock; tests pin the clock for determinism.
		int64_t now = -1;

		// Daemon-loop intervals (seconds of monotonic time).
		double announceInterval = 5.0;
		double scanInterval = 30.0;
		double connectInterval = 5.0;
	};

	class Node {
		public:
			Node(RNS::Identity& identity, RNS::Reticulum& reticulum, FileSystem* fs, const NodeOptions& options);

			const std::string& share() const { return _share; }
			const std::string& destinationHash() const { return _destinationHash; }

			Spool& spool() { return *_spool; }
			SyncEngine& engine() { return *_engine; }
			Transport& transport() { return *_transport; }
			Dispatcher& dispatcher() { return *_dispatcher; }

			// The replicated share policy the dispatcher authorizes against.
			// Hosts that add dispatcher handlers beyond the built-in set (the
			// §9 ``cmd=lxm`` paper handler) bind to this same state, so
			// policy deltas land where the allowlist evaluates.
			SharePolicy& policy() { return *_policy; }

			// One daemon iteration: announce, prune seen, dial the peer
			// when no link is up, scan + enqueue proactive jobs, drain
			// established links, retry stale custody. Call from the pump
			// loop.
			void runOnce();

		private:
			std::string _share;
			std::string _destinationHash;
			Bytes _identityHash;
			FileSystem* _fs;
			std::unique_ptr<Spool> _spool;
			std::unique_ptr<SyncIndex> _index;
			std::unique_ptr<SyncEngine> _engine;
			std::unique_ptr<ShareAuthority> _authority;
			std::unique_ptr<ProvisionedCaps> _provisioned;
			std::map<std::string, ShareMount> _mounts;
			std::unique_ptr<SharePolicy> _policy;
			std::map<std::string, Handler> _handlers;
			std::unique_ptr<Dispatcher> _dispatcher;
			std::unique_ptr<Transport> _transport;

			double _nextAnnounce = 0.0;
			double _nextSeenPrune = 0.0;
			double _nextConnect = 0.0;
			double _nextScan = 0.0;
			NodeOptions _options;
	};

}
