/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "Handlers.h"

#include <cstdio>

#include <ctime>

#include "Custody.h"
#include "Grades.h"

namespace Rrcp {

	namespace {

		uint32_t timeOf(int64_t now) {
			return now >= 0 ? uint32_t(now) : uint32_t(time(nullptr));
		}

		Bytes bytesFromHex(const std::string& hex) {
			Bytes out;
			if (!hexToBytes(hex, out)) {
				throw Error("malformed hex hash: " + hex);
			}
			return out;
		}

		// Routable destination for a reply to *envelope*, when known.
		std::string senderDestination(const Envelope& envelope, HandlerContext& context) {
			if (!context.senderDestinationHash.empty()) {
				return bytesToHex(context.senderDestinationHash);
			}
			return envelope.fields.at("src");
		}

		// Route a job to its mounted share, rejecting unknown ones.
		//
		// The dispatcher authorizes against the object the *envelope*
		// claims (``rrcp:sync:<share>``), so a peer with a legitimate
		// write grant on one mounted share could otherwise push into a
		// different mounted share. Every job must name a share this node
		// actually mounts.
		const ShareMount& mountFor(
			const std::map<std::string, ShareMount>& mounts,
			const std::map<std::string, std::string>& args
		) {
			auto arg = args.find("share");
			if (arg != args.end()) {
				auto mount = mounts.find(arg->second);
				if (mount != mounts.end()) {
					return mount->second;
				}
			}
			std::string mounted;
			for (const auto& entry : mounts) {
				if (!mounted.empty()) {
					mounted += ", ";
				}
				mounted += entry.first;
			}
			throw Error("share mismatch: this node mounts " +
				(mounted.empty() ? "none" : mounted) +
				", not '" + (arg == args.end() ? "" : arg->second) + "'");
		}

		void enqueueJob(
			Spool& spool,
			const ShareMount& mount,
			const std::string& identityHash,
			const std::string& cmd,
			const std::string& grade,
			const Bytes& payload,
			const std::string& relation,
			const std::string& dstHex,
			uint32_t ttl,
			uint32_t now
		) {
			std::map<std::string, std::string> fields;
			fields["v"] = "1";
			fields["id"] = randomJobId();
			fields["grade"] = grade;
			fields["src"] = identityHash;
			fields["dst"] = dstHex;
			fields["created"] = std::to_string(now);
			fields["ttl"] = std::to_string(ttl);
			fields["cmd"] = cmd;
			fields["args"] = "share=" + mount.share();
			fields["cap"] = mount.authority->mint(relation, bytesFromHex(identityHash), Dacar::pack(uint64_t(now) * 1000ULL, 0));
			spool.enqueue(Envelope(fields, payload));
		}

	}

	std::map<std::string, Handler> buildHandlers(
		const std::map<std::string, ShareMount>& mounts,
		Spool& spool,
		const std::string& identityHash,
		uint32_t ttl,
		int64_t now,
		ContentStore* contentStore,
		const std::string& fetchInbox
	) {
		std::map<std::string, Handler> handlers;

		if (contentStore != nullptr) {
			handlers["content-sync"] = [contentStore](
				const Envelope& envelope,
				const std::map<std::string, std::string>&,
				HandlerContext&
			) {
				// Apply a content-sync batch into the local content store
				// (profiles/content-sync.md §4.1); the §5 authorization
				// has already verified the sender's write grant on the
				// collection object.
				ContentStore::Stats stats = contentStore->applyBatch(envelope.payload);
				std::fprintf(
					stderr,
					"rrcpd: content-sync %d slots, %d items, %d articles, %d stale, %d invalid\n",
					stats.slots, stats.items, stats.articles, stats.stale, stats.invalid
				);
			};
		}

		if (!fetchInbox.empty()) {
			handlers["content-fetch"] = [&spool, fetchInbox](
				const Envelope& envelope,
				const std::map<std::string, std::string>& args,
				HandlerContext&
			) {
				// The §4.3 demand-driven fetch: the §5 execute
				// authorization has already run; SSRF-guard the URL and
				// drop a validated job file into the gateway's inbox —
				// never an envelope (D14). Fulfillment is asynchronous:
				// the result arrives as ordinary content-sync delivery.
				auto url = args.find("url");
				auto kind = args.find("kind");
				const std::string checkedUrl = url != args.end() ? url->second : "";
				const std::string checkedKind =
					kind != args.end() && !kind->second.empty() ? kind->second : "article";
				ssrfCheckUrl(checkedUrl);
				const std::string path = writeFetchJob(
					spool.fs(), fetchInbox, checkedUrl, checkedKind
				);
				std::fprintf(stderr, "rrcpd: content-fetch queued %s as %s\n",
					checkedUrl.c_str(), path.substr(path.rfind('/') + 1).c_str());
			};
		}

		handlers["sync-manifest"] = [&mounts, &spool, identityHash, ttl, now](
			const Envelope& envelope,
			const std::map<std::string, std::string>& args,
			HandlerContext& context
		) {
			const ShareMount& mount = mountFor(mounts, args);
			ManifestDecision decision = mount.engine->receiveManifest(envelope.payload);
			std::string replyTo = senderDestination(envelope, context);
			if (!decision.pull.empty()) {
				std::string pullText;
				for (const auto& path : decision.pull) {
					pullText += path + "\n";
				}
				Bytes payload(pullText.begin(), pullText.end());
				enqueueJob(spool, mount, identityHash, "sync-pull", "A", payload,
					RELATION_READ, replyTo, ttl, timeOf(now));
			}
			if (!decision.delta.empty()) {
				enqueueJob(spool, mount, identityHash, "sync-delta", "G", decision.delta,
					RELATION_WRITE, replyTo, ttl, timeOf(now));
			}
			auto noAck = args.find("no_ack");
			if (noAck == args.end() || noAck->second.empty()) {
				// answer with our own manifest so the sender discovers
				// local-only edits; flagged no_ack=1 so the exchange
				// terminates. A read-only mount cannot mint the reply's
				// write cap: skip the reply (the pull/delta answers above
				// already went out).
				try {
					Envelope reply = manifestEnvelope(
						*mount.engine, *mount.authority, identityHash, replyTo, ttl, now
					);
					reply.fields["args"] += " no_ack=1";
					spool.enqueue(reply);
				} catch (const MissingCapError&) {
				}
			}
		};

		handlers["sync-pull"] = [&mounts, &spool, identityHash, ttl, now](
			const Envelope& envelope,
			const std::map<std::string, std::string>& args,
			HandlerContext& context
		) {
			const ShareMount& mount = mountFor(mounts, args);
			std::vector<std::string> paths;
			std::string text(envelope.payload.begin(), envelope.payload.end());
			size_t start = 0;
			while (start <= text.size()) {
				size_t end = text.find('\n', start);
				if (end == std::string::npos) {
					end = text.size();
				}
				if (end > start) {
					paths.push_back(text.substr(start, end - start));
				}
				start = end + 1;
				if (end == text.size()) {
					break;
				}
			}
			Bytes delta = mount.engine->buildPullDelta(paths);
			if (!delta.empty()) {
				enqueueJob(spool, mount, identityHash, "sync-delta", "G", delta,
					RELATION_WRITE, senderDestination(envelope, context), ttl, timeOf(now));
			}
		};

		handlers["sync-delta"] = [&mounts](
			const Envelope& envelope,
			const std::map<std::string, std::string>& args,
			HandlerContext&
		) {
			const ShareMount& mount = mountFor(mounts, args);
			mount.engine->applyDelta(envelope.payload);
		};

		handlers["rrcp-ccs"] = [&spool](
			const Envelope& envelope,
			const std::map<std::string, std::string>&,
			HandlerContext& context
		) {
			// Reconcile our ``custody/`` queue against a received CCS (§4.2).
			//
			// Only jobs actually addressed to the CCS sender are cleared,
			// so a hostile peer cannot wave away custody for jobs bound
			// elsewhere: the custody envelope's ``dst`` must match the
			// attested sender's transport destination hash (link bearers)
			// or the CCS ``src`` (self-attested physical-media bearers,
			// §4.3). Terminal rejections clear the queue too — retrying a
			// cap-denied or handler-error job is pointless.
			if (!context.senderHash.empty() &&
			    envelope.fields.at("src") != bytesToHex(context.senderHash)) {
				// the record did not originate with the peer that sent it
				return;
			}
			std::string dstHex = context.senderDestinationHash.empty()
				? envelope.fields.at("src")
				: bytesToHex(context.senderDestinationHash);
			CcsSignal signal = parseCcs(envelope.payload);
			std::set<std::string> wanted(signal.accepted.begin(), signal.accepted.end());
			for (const auto& rejected : signal.rejected) {
				wanted.insert(rejected.first);
			}
			std::vector<std::string> ours;
			for (const auto& job : spool.jobs("custody")) {
				const Envelope& custodyJob = job.first;
				if (custodyJob.fields.at("dst") == dstHex && wanted.count(custodyJob.id())) {
					ours.push_back(custodyJob.id());
				}
			}
			spool.clearCustody(ours);
		};

		handlers["rrcp-report"] = [](
			const Envelope&,
			const std::map<std::string, std::string>&,
			HandlerContext&
		) {
			// Accept a disposition report (§3.1). The dispatcher's xferlog
			// already accounts the record; nothing further to do.
		};

		return handlers;
	}

	Envelope manifestEnvelope(
		SyncEngine& engine,
		CapMinter& authority,
		const std::string& identityHash,
		const std::string& peerHash,
		uint32_t ttl,
		int64_t now
	) {
		uint32_t stamp = timeOf(now);
		uint32_t baseSeq = engine.index().seq;
		engine.index().bumpSeq();
		engine.persist();
		std::map<std::string, std::string> fields;
		fields["v"] = "1";
		fields["id"] = randomJobId();
		fields["grade"] = "A";
		fields["src"] = identityHash;
		fields["dst"] = peerHash;
		fields["created"] = std::to_string(stamp);
		fields["ttl"] = std::to_string(ttl);
		fields["cmd"] = "sync-manifest";
		fields["args"] = "share=" + engine.index().share +
			" base_seq=" + std::to_string(baseSeq) +
			" new_seq=" + std::to_string(engine.index().seq);
		fields["cap"] = authority.mint(
			RELATION_WRITE, bytesFromHex(identityHash), Dacar::pack(uint64_t(stamp) * 1000ULL, 0)
		);
		return Envelope(fields, engine.manifestPayload());
	}

	Envelope deltaEnvelope(
		Spool& spool,
		CapMinter& authority,
		const std::string& identityHash,
		const std::string& peerHash,
		const std::string& share,
		const Bytes& payload,
		uint32_t ttl,
		int64_t now
	) {
		uint32_t stamp = timeOf(now);
		std::map<std::string, std::string> fields;
		fields["v"] = "1";
		fields["id"] = randomJobId();
		fields["grade"] = "G";
		fields["src"] = identityHash;
		fields["dst"] = peerHash;
		fields["created"] = std::to_string(stamp);
		fields["ttl"] = std::to_string(ttl);
		fields["cmd"] = "sync-delta";
		fields["args"] = "share=" + share;
		fields["cap"] = authority.mint(
			RELATION_WRITE, bytesFromHex(identityHash), Dacar::pack(uint64_t(stamp) * 1000ULL, 0)
		);
		Envelope envelope(fields, payload);
		spool.enqueue(envelope);
		return envelope;
	}

	// ---- §9: the lxm sealed-paper delivery handler ----

	namespace {

		void applyDelta(SharePolicy& policy, const Bytes& content) {
			if (content.empty()) {
				throw AuthorizationError("delta payload is empty");
			}
			Dacar::Operation operation;
			try {
				operation = Dacar::Operation::from_payload(toRns(content));
			} catch (const std::exception&) {
				throw AuthorizationError("malformed delta payload");
			}
			policy.applyOperation(operation);
		}

	} // namespace

	Handler buildLxmHandler(
		SharePolicy* policy,
		const RNS::Identity& localIdentity,
		const IdentityResolver& resolver
	) {
		return [policy, localIdentity, resolver](
			const Envelope& envelope,
			const std::map<std::string, std::string>& args,
			HandlerContext& context
		) {
			(void)args;
			(void)context;
			UnsealedPaper unsealed;
			try {
				unsealed = unseal(envelope.payload, localIdentity, resolver);
			} catch (const PaperError&) {
				throw CommandRejected("unseal-failed");
			}
			// §5 receipt, §9.1: the unsealed contents surface on the
			// receipt regardless of dispatch outcome, so hosts whose
			// policy store lives above the dispatcher (e.g. a graph-owned
			// Dacar store) can apply the same verified operations
			context.paperTitle = unsealed.title;
			context.paperSource = unsealed.sourceHash;
			context.paperContent = unsealed.content;
			if (unsealed.title == TITLE_DACAR_DELTA) {
				applyDelta(*policy, unsealed.content);
				return;
			}
			if (unsealed.title == TITLE_DACAR_BATCH) {
				// every element verified and applied individually, invalid
				// ones dropped alone (Dacar SPEC §11.2.4)
				std::vector<Bytes> elements;
				try {
					elements = msgpackArrayElements(unsealed.content);
				} catch (const PaperError&) {
					throw CommandRejected("malformed-batch");
				}
				size_t merged = 0;
				for (const Bytes& element : elements) {
					try {
						applyDelta(*policy, element);
						merged++;
					} catch (const AuthorizationError& error) {
						// dropped alone, never silent
						std::fprintf(
							stderr,
							"rrcpd: lxm batch element dropped on job %s: %s\n",
							envelope.id().c_str(),
							error.what()
						);
					}
				}
				if (merged == 0) {
					throw CommandRejected("batch-empty");
				}
				return;
			}
			throw CommandRejected("title-denied");
		};
	}

	Bytes sealPolicyPayload(
		const RNS::Identity& recipient,
		const RNS::Identity& sender,
		const std::vector<std::string>& tokens,
		double timestamp
	) {
		std::vector<Bytes> decoded;
		for (const std::string& token : tokens) {
			Dacar::Operation operation = decodeCap(token);
			decoded.push_back(fromRns(operation.to_payload()));
		}
		if (decoded.empty()) {
			throw Error("at least one policy token is required");
		}
		if (decoded.size() == 1) {
			return seal(
				recipient, sender, TITLE_DACAR_DELTA, decoded[0], std::map<std::string, Bytes>(), timestamp
			);
		}
		return seal(
			recipient, sender, TITLE_DACAR_BATCH, packBinArray(decoded), std::map<std::string, Bytes>(), timestamp
		);
	}

}
