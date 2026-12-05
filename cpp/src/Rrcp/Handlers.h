/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Allowlisted §6.2 handlers — the daemon's share wiring.
 *
 * Handlers route by the envelope's ``share`` arg — the §6 named-share
 * dispatch: an unknown share is rejected, and the §5 Dacar authorization
 * has already evaluated the job against the claimed ``rrcp:sync:<share>``.
 *
 * Reply jobs (sync-pull, sync-delta answers) are addressed to the
 * *sender's transport destination hash* when the convergence layer
 * provides one (HandlerContext::senderDestinationHash), falling back to
 * the sender's identity hash for out-of-band ingest, so they work over
 * any inbound link regardless of whether this node has a peer configured
 * for proactive pushes. Jobs carry caps minted for this node's own
 * identity hash (this node's grants on the shared namespace).
 *
 * Dedicated to the public domain (CC0 1.0).
 */

#pragma once

#include <functional>

#include <map>

#include "Auth.h"
#include "Dispatcher.h"
#include "Spool.h"
#include "Sync/Engine.h"

namespace Rrcp {

	// One week (§3.1), the daemon default ttl for daemon-issued jobs.
	constexpr uint32_t DEFAULT_TTL = 604800;

	// One §6 named share wired into a daemon: its sync engine, the cap
	// authority used to mint tokens for it, and the proactive peer
	// destination hash (hex, or empty for a passive node).
	struct ShareMount {
		SyncEngine* engine;
		ShareAuthority* authority;
		std::string peer;

		const std::string& share() const { return engine->index().share; }
	};

	// Build the allowlisted §6.2 handlers wired to reply-job enqueueing.
	//
	// *mounts* maps share name to ShareMount. *now* of -1 means wall clock.
	std::map<std::string, Handler> buildHandlers(
		const std::map<std::string, ShareMount>& mounts,
		Spool& spool,
		const std::string& identityHash,
		uint32_t ttl = DEFAULT_TTL,
		int64_t now = -1
	);

	// Build one proactive sync-manifest job toward *peerHash* (hex).
	//
	// The share ``seq`` is bumped and echoed as ``base_seq``/``new_seq``
	// args (SPEC.md §3.1 example), so every manifest carries a distinct
	// payload: §5 replay deduplication would otherwise drop identical
	// periodic manifests before the receiver re-compares version vectors,
	// and one-sided peer edits would never be discovered.
	Envelope manifestEnvelope(
		SyncEngine& engine,
		ShareAuthority& authority,
		const std::string& identityHash,
		const std::string& peerHash,
		uint32_t ttl = DEFAULT_TTL,
		int64_t now = -1
	);

	// Build one sync-delta job toward *peerHash* (hex).
	Envelope deltaEnvelope(
		Spool& spool,
		ShareAuthority& authority,
		const std::string& identityHash,
		const std::string& peerHash,
		const std::string& share,
		const Bytes& payload,
		uint32_t ttl = DEFAULT_TTL,
		int64_t now = -1
	);

}
