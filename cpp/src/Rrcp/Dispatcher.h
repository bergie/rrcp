/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Execution dispatcher — SPEC.md §5.
 *
 * When a job lands in ``rx/`` the dispatcher runs the pipeline: dedup
 * against ``seen/``, expiration, Dacar authorization of the ``cap`` token,
 * allowlisted handler execution, commit, and ``xferlog`` accounting.
 * Arbitrary shell execution is forbidden — only handlers explicitly
 * registered for a ``cmd`` run, and share-scoped commands are rejected
 * without a valid capability.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#pragma once

#include <functional>

#include <map>

#include "Auth.h"
#include "Envelope.h"
#include "Spool.h"

namespace Rrcp {

	// Parse ``share=notes base_seq=41`` into a map. Throws Rrcp::Error on
	// a malformed or duplicate key (the Python ArgumentError).
	std::map<std::string, std::string> parseArgs(const std::string& value);

	// Connection context handed to every handler: the link-attested sender
	// identity hash (§4.1 CLAs) and the sender's routable transport
	// destination hash, so reply jobs are addressed to a routable
	// destination. Both may be empty.
	struct HandlerContext {
		Bytes senderHash;
		Bytes senderDestinationHash;
		// §5 receipt, §9.1: handlers surface per-job receipt fields here —
		// the ``lxm`` handler deposits the unsealed paper contents
		// (title, source hash, plaintext) so hosts whose policy store
		// lives above the dispatcher can apply the same verified operations
		std::string paperTitle;
		Bytes paperSource;
		Bytes paperContent;
	};

	// A handler rejects the job; *reason* becomes the xferlog disposition.
	// Handlers use this for terminal rejections the dispatcher itself
	// cannot judge (e.g. the §9 ``lxm`` handler's ``unseal-failed`` and
	// ``title-denied``) — the same vocabulary the CCS/rejection records
	// use.
	class CommandRejected : public Error {
		public:
			explicit CommandRejected(const std::string& reason) : Error(reason), reason(reason) {}
			const std::string reason;
	};

	// The allowlist: registered handlers are the only executable commands.
	using Handler = std::function<void(
		const Envelope&,
		const std::map<std::string, std::string>&,
		HandlerContext&
	)>;

	// Bearers whose carrier itself vouches for delivery integrity, so a
	// job's self-declared ``src`` field is acceptable as the authorization
	// identity: physical-media sneakernet and LXMF paper ingest (§4.3).
	// Over any link-based bearer the sender must instead be attested by
	// the convergence layer (link identity, §4.1) — caps are bearer
	// tokens, so an unattested ``src`` claim must never authorize a job.
	bool isSelfAttestedBearer(const std::string& bearer);

	// Outcome of processing one ``rx/`` job. ``status`` is one of
	// ``delivered``, ``duplicate``, ``expired``, or ``rejected``;
	// convergence layers turn receipts into Compressed Custody Signals
	// and disposition reports (§4.2, §3.1 flags).
	struct Receipt {
		std::string id;
		std::string src;
		std::string cmd;
		std::string grade;
		std::string status;
		std::string reason;
		size_t size = 0;
		long durationMs = 0;
		bool custody = false;
		bool reportDelivery = false;
		bool reportDeletion = false;
		// The sender's routable transport destination hash, provided by
		// link-based convergence layers so CCS/report records reach the
		// peer instead of an unroutable identity hash. Empty when absent.
		Bytes senderDestinationHash;
		// For §9 cmd=lxm jobs the handler surfaces the unsealed paper
		// contents here (§5 receipt, §9.1).
		std::string paperTitle;
		Bytes paperSource;
		Bytes paperContent;
	};

	// Consumes ``rx/`` jobs through the §5 pipeline. *policy* is a
	// SharePolicy and is mandatory — there is no unauthenticated dispatch
	// path. *handlers* maps ``cmd`` names to handlers; this is the
	// allowlist. *now* of -1 means wall clock (tests pin it for
	// determinism, mirroring the Python port).
	class Dispatcher {
		public:
			Dispatcher(Spool* spool, SharePolicy* policy, std::map<std::string, Handler> handlers, int64_t now = -1);

			// Allowlist access (the Python port mutates
			// dispatcher.handlers in tests and daemon setup).
			std::map<std::string, Handler>& handlers() { return _handlers; }

			// The replicated share policy authorization evaluates against
			// — the C++ counterpart of the Python and JavaScript
			// dispatchers' public ``policy`` attribute, so embedded hosts
			// that add handlers beyond the built-in set (the §9
			// ``cmd=lxm`` paper handler) bind to the same state.
			SharePolicy* policy() { return _policy; }

			// Process every job currently in ``rx/``; returns receipts in
			// filename order. Unlike ``tx/``, ``rx/`` may contain files that
			// do not parse (they can arrive via sneakernet or a lenient
			// carrier, §4.3); those are removed and reported as
			// ``rejected:malformed-envelope``. *now* of -1 means wall clock.
			// *senderHash* is the link-attested RNS Identity hash of the
			// sender (§4.1 CLAs). Over link-based bearers it is mandatory:
			// without it authorization fails with ``unauthenticated-sender``
			// rather than falling back to the attacker-chosen ``src`` field.
			// Only self-attested physical-media bearers (sneakernet, paper)
			// fall back to ``src``.
			std::vector<Receipt> processRx(
				const std::string& bearer = "-",
				int64_t now = -1,
				const Bytes& senderHash = Bytes(),
				const Bytes& senderDestinationHash = Bytes()
			);

		private:
			Receipt processPath(
				const std::string& path,
				const std::string& bearer,
				int64_t now,
				Bytes senderHash,
				const Bytes& senderDestinationHash
			);

			std::pair<std::string, std::string> run(
				const Envelope& envelope,
				const std::string& path,
				int64_t now,
				const std::string& bearer,
				Bytes& senderHash,
				const Bytes& senderDestinationHash,
				HandlerContext& context
			);

			void log(
				int64_t now,
				const std::string& src,
				const std::string& grade,
				const std::string& cmd,
				size_t size,
				long durationMs,
				const std::string& bearer,
				const std::string& status,
				const std::string& reason
			);

			Spool* _spool;
			SharePolicy* _policy;
			std::map<std::string, Handler> _handlers;
			int64_t _now;
	};

}
