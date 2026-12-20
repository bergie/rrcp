/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "Dispatcher.h"

#include <algorithm>

#include <chrono>

#include <cstdio>

#include <ctime>

#include "Sha256.h"

namespace Rrcp {

	namespace {

		bool endsWith(const std::string& text, const std::string& suffix) {
			return text.size() >= suffix.size() &&
			       text.compare(text.size() - suffix.size(), suffix.size(), suffix) == 0;
		}

		Bytes bytesFromHexOrEmpty(const std::string& hex) {
			Bytes out;
			if (!hexToBytes(hex, out)) {
				out.clear();
			}
			return out;
		}

		long monotonicMs() {
			return long(std::chrono::duration_cast<std::chrono::milliseconds>(
				std::chrono::steady_clock::now().time_since_epoch()
			).count());
		}

	}

	std::map<std::string, std::string> parseArgs(const std::string& value) {
		std::map<std::string, std::string> args;
		std::string token;
		for (size_t i = 0; i <= value.size(); i++) {
			if (i == value.size() || value[i] == ' ') {
				if (!token.empty()) {
					size_t eq = token.find('=');
					if (eq == std::string::npos || eq == 0 || args.count(token.substr(0, eq))) {
						throw Error("malformed args token: " + token);
					}
					args[token.substr(0, eq)] = token.substr(eq + 1);
					token.clear();
				}
				continue;
			}
			token += value[i];
		}
		return args;
	}

	bool isSelfAttestedBearer(const std::string& bearer) {
		return bearer == "sneakernet" || bearer == "paper";
	}

	Dispatcher::Dispatcher(Spool* spool, SharePolicy* policy, std::map<std::string, Handler> handlers, int64_t now)
		: _spool(spool),
		_policy(policy),
		_handlers(std::move(handlers)),
		_now(now)
	{}

	std::vector<Receipt> Dispatcher::processRx(
		const std::string& bearer,
		int64_t now,
		const Bytes& senderHash,
		const Bytes& senderDestinationHash
	) {
		std::vector<Receipt> receipts;
		std::string directory = joinPath(_spool->root(), "rx");
		std::vector<std::string> names = _spool->fs()->listDir(directory);
		std::sort(names.begin(), names.end());
		for (const auto& name : names) {
			if (!endsWith(name, ".rrcp")) {
				continue;
			}
			receipts.push_back(
				processPath(
					joinPath(directory, name),
					bearer,
					now,
					senderHash,
					senderDestinationHash
				)
			);
		}
		return receipts;
	}

	Receipt Dispatcher::processPath(
		const std::string& path,
		const std::string& bearer,
		int64_t now,
		Bytes senderHash,
		const Bytes& senderDestinationHash
	) {
		long started = monotonicMs();
		int64_t stamp = now >= 0 ? now : (_now >= 0 ? _now : int64_t(time(nullptr)));
		size_t size = _spool->fs()->fileSize(path);
		std::string name = path;
		size_t slash = name.find_last_of('/');
		if (slash != std::string::npos) {
			name = name.substr(slash + 1);
		}

		Envelope envelope;
		std::string status;
		std::string reason;
		std::string paperTitle;
		Bytes paperSource;
		Bytes paperContent;
		if (size > MAX_ENVELOPE_BYTES) {
			// files can land in rx/ past the ingest bound only via a
			// lenient sneakernet drop (§4.3); consume them without reading
			_spool->fs()->remove(path);
			status = "rejected";
			reason = "oversized-envelope";
		} else {
			bool parsed = false;
			try {
				envelope = parseEnvelope(_spool->fs()->readFile(path));
				parsed = true;
			} catch (const Error&) {
				parsed = false;
			}
			if (!parsed) {
				_spool->fs()->remove(path);
				status = "rejected";
				reason = "malformed-envelope";
			} else {
				HandlerContext context;
				context.senderHash = senderHash;
				context.senderDestinationHash = senderDestinationHash;
				std::tie(status, reason) = run(
					envelope, path, stamp, bearer, senderHash, senderDestinationHash, context
				);
				paperTitle = context.paperTitle;
				paperSource = context.paperSource;
				paperContent = context.paperContent;
				// every terminal state consumes the job from rx/
				_spool->fs()->remove(path);
			}
		}

		long durationMs = monotonicMs() - started;
		std::string id = envelope.fields.count("id") ? envelope.id() : name;
		std::string src = envelope.fields.count("src") ? envelope.fields["src"] : "-";
		std::string cmd = envelope.fields.count("cmd") ? envelope.cmd() : "-";
		std::string grade = envelope.fields.count("grade") ? envelope.grade() : "-";
		if (status.empty()) {
			// rejected before parsing: mirror the Python _MalformedEnvelope
			id = endsWith(name, ".rrcp") ? name.substr(0, name.size() - 5) : name;
			src = "-";
			cmd = "-";
			grade = "-";
		}
		log(stamp, src, grade, cmd, size, durationMs, bearer, status, reason);

		Receipt receipt;
		receipt.id = id;
		receipt.src = src;
		receipt.cmd = cmd;
		receipt.grade = grade;
		receipt.status = status;
		receipt.reason = reason;
		receipt.size = size;
		receipt.durationMs = durationMs;
		receipt.custody = envelope.hasFlag("custody");
		receipt.reportDelivery = envelope.hasFlag("report-deliv");
		receipt.reportDeletion = envelope.hasFlag("report-del");
		receipt.senderDestinationHash = senderDestinationHash;
		receipt.paperTitle = paperTitle;
		receipt.paperSource = paperSource;
		receipt.paperContent = paperContent;
		return receipt;
	}

	std::pair<std::string, std::string> Dispatcher::run(
		const Envelope& envelope,
		const std::string& path,
		int64_t now,
		const std::string& bearer,
		Bytes& senderHash,
		const Bytes& senderDestinationHash,
		HandlerContext& context
	) {
		(void)path;
		// Replay marker: digest over the FULL serialized envelope, not just
		// the payload. A retransmitted job has byte-identical serialization
		// and is deduplicated; a new job that merely carries an identical
		// payload (e.g. a periodic sync-manifest, whose re-evaluation is the
		// point) is processed again — handlers are idempotent.
		std::string marker = bytesToHex(sha256(envelope.serialize()));

		// 1. Deduplication (§5): replayed jobs get a duplicate ACK if the
		// sender asked for custody, and are dropped.
		if (_spool->hasSeen(marker)) {
			return { "duplicate", "" };
		}

		// 2. Expiration check (§5): past created + ttl the job dies.
		if (envelope.expired(uint32_t(now))) {
			return { "expired", "" };
		}

		std::string cmd = envelope.cmd();
		auto handlerEntry = _handlers.find(cmd);
		if (handlerEntry == _handlers.end()) {
			return { "rejected", "unknown-cmd" };
		}

		std::map<std::string, std::string> args;
		try {
			args = parseArgs(envelope.fields.count("args") ? envelope.fields.at("args") : "");
		} catch (const Error&) {
			return { "rejected", "malformed-args" };
		}

		// 3. Dacar authorization (§5): every user command requires a valid
		// cap token — sync verbs for the exact relation they need on the
		// share, other commands an execute grant on rrcp:cmd:<cmd> —
		// granted to the authenticated sender (link identity when the CLA
		// provides one; the envelope src only on self-attested
		// physical-media bearers).
		AuthTarget target;
		AuthRequirement requirement = authorizationTarget(cmd, args, target);
		if (requirement == AuthRequirement::Malformed) {
			return { "rejected", "malformed-args" };
		}
		if (requirement == AuthRequirement::Required) {
			if (senderHash.empty()) {
				if (!isSelfAttestedBearer(bearer)) {
					return { "rejected", "unauthenticated-sender" };
				}
				senderHash = bytesFromHexOrEmpty(envelope.fields.at("src"));
				if (senderHash.empty()) {
					return { "rejected", "malformed-args" };
				}
			}
			try {
				_policy->authorizeObject(
					target.objectId,
					target.relation,
					envelope.fields.count("cap") ? envelope.fields.at("cap") : "",
					senderHash
				);
			} catch (const AuthorizationError&) {
				return { "rejected", "cap-denied" };
			}
		}

		// 4. Allowlisted handler execution; handler failures are contained.
		try {
			handlerEntry->second(envelope, args, context);
		} catch (const CommandRejected& rejection) {
			return { "rejected", rejection.reason };
		} catch (const std::exception&) {
			// contained, but never silent: an unlogged handler failure is
			// undiagnosable on a headless node
			std::fprintf(
				stderr,
				"rrcpd: handler %s failed on job %s\n",
				cmd.c_str(),
				envelope.id().c_str()
			);
			return { "rejected", "handler-error" };
		}

		// 5. Commit: mark seen so replays are caught.
		_spool->markSeen(marker);
		return { "delivered", "" };
	}

	void Dispatcher::log(
		int64_t now,
		const std::string& src,
		const std::string& grade,
		const std::string& cmd,
		size_t size,
		long durationMs,
		const std::string& bearer,
		const std::string& status,
		const std::string& reason
	) {
		// one audit line to ``state/xferlog`` (§5 accounting)
		std::string statusToken = reason.empty() ? status : status + ":" + reason;
		char line[256];
		std::snprintf(
			line, sizeof(line), "%lld %s %zu %ld %s %s %s %s\n",
			(long long)now, src.c_str(), size, durationMs, bearer.c_str(),
			grade.c_str(), cmd.c_str(), statusToken.c_str()
		);
		std::string text(line);
		Bytes data(text.begin(), text.end());
		_spool->fs()->appendFile(joinPath(joinPath(_spool->root(), "state"), "xferlog"), data);
	}

}
