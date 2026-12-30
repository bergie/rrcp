/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "Transport.h"

#include <cstdio>

#include <cstdlib>

#include "Custody.h"
#include "Grades.h"

#include <microReticulum/Resource.h>
#include <microReticulum/Transport.h>
#include <microReticulum/Utilities/OS.h>

namespace Rrcp {

	namespace {

		// The callbacks are C function pointers without user-data; the
		// single-threaded pump model means one active Transport per
		// process routes every callback (same pattern as the Dacar C++
		// port's RnsChallenge).
		Transport* g_active = nullptr;

		void onDestinationLinkEstablished(RNS::Link& link) {
			if (g_active) {
				g_active->inboundLinkEstablished(link);
			}
		}

		RNS::Bytes exec_generator(
			const RNS::Bytes& path,
			const RNS::Bytes& data,
			const RNS::Bytes& request_id,
			const RNS::Bytes& link_id,
			const RNS::Identity& remote_identity,
			double requested_at
		) {
			(void)path;
			(void)request_id;
			(void)requested_at;
			if (g_active == nullptr) {
				return RNS::Bytes();
			}
			return RNS::Bytes(g_active->execRequest(data, link_id, remote_identity));
		}

		Rrcp::Bytes fromRns(const RNS::Bytes& data) {
			return Rrcp::Bytes(data.data(), data.data() + data.size());
		}

		RNS::Bytes toRns(const Rrcp::Bytes& data) {
			return RNS::Bytes(data.data(), data.size());
		}

		bool startsWith(const RNS::Bytes& data, const char* prefix) {
			size_t len = std::strlen(prefix);
			return data.size() >= len && std::memcmp(data.data(), prefix, len) == 0;
		}

		// Single-flight outbound request/response state, like the Dacar
		// port's challenge client: at most one exec request in flight.
		bool g_request_done = false;
		RNS::Bytes g_request_response;

		void on_request_response(const RNS::RequestReceipt& receipt) {
			g_request_response = receipt.get_response();
			g_request_done = true;
		}

		void on_request_failed(const RNS::RequestReceipt& receipt) {
			(void)receipt;
			g_request_done = true;
		}

		// Single-flight outbound resource state.
		bool g_resource_done = false;
		bool g_resource_complete = false;

		void on_resource_concluded_send(const RNS::Resource& resource) {
			g_resource_done = true;
			g_resource_complete = resource.status() == RNS::Type::Resource::COMPLETE;
		}

		// The static-teardown sentinel (see ~Transport): set by an atexit
		// handler the first Transport constructor registers, which runs
		// before every static destructor ([basic.start.term]).
		bool g_static_teardown = false;

	}

	Transport::~Transport() {
		/* microReticulum's Destination destructor skips deregistration (it
		 * may run while the transport's own collections are being torn
		 * down), so destroying a node leaves the rrcp transport destination
		 * registered with the shared Transport — the next start of a node
		 * with the same identity then fails with "already registered".
		 * Deregister here, while this object is alive and the shared
		 * collections are stable.
		 *
		 * Except during static teardown: RNS's file-scope statics (the
		 * destination table among them) are destroyed in an unspecified
		 * order relative to a host's own statics, and deregistering into an
		 * already-destroyed table faults (observed as a segfault in
		 * RNS::Bytes::compare at process exit). The g_static_teardown
		 * sentinel — set by an atexit handler the first constructor
		 * registers — separates the two phases: atexit handlers registered
		 * during main() run before every static destructor
		 * ([basic.start.term]), so a Transport destroyed through static
		 * destruction skips the deregister while a mid-process node rebuild
		 * still deregisters. Reticulum::get_instance() cannot serve as the
		 * guard: microReticulum returns a static NONE-type handle the real
		 * constructor never assigns, so it always reads false. */
		if (g_static_teardown) {
			return;
		}
		RNS::Transport::deregister_destination(_destination);
	}

	Transport::Transport(
		RNS::Identity& identity,
		Spool* spool,
		Dispatcher* dispatcher,
		RNS::Reticulum& reticulum,
		const std::string& maxGrade,
		int64_t maxBytes,
		uint32_t custodyRetry,
		int64_t now
	) : _identity(identity),
		_spool(spool),
		_dispatcher(dispatcher),
		_reticulum(&reticulum),
		_maxGrade(maxGrade),
		_maxBytes(maxBytes),
		_custodyRetry(custodyRetry),
		_now(now),
		_destination(
			identity,
			RNS::Type::Destination::IN,
			RNS::Type::Destination::SINGLE,
			"rrcp",
			"transport"
		)
	{
		// register the static-teardown sentinel once (see ~Transport):
		// atexit handlers registered during main() run before every static
		// destructor, so the flag is set before RNS's file-scope statics —
		// and any host static — are destroyed
		static const bool teardown_sentinel_registered = []() {
			std::atexit([]() { g_static_teardown = true; });
			return true;
		}();
		(void)teardown_sentinel_registered;
		g_active = this;
		_destination.accepts_links(true);
		_destination.set_link_established_callback(onDestinationLinkEstablished);
		_destination.register_request_handler(
			// auto_compress off: microReticulum cannot emit bz2, and the
			// responses are tiny ack strings anyway
			RNS::Bytes(EXEC_PATH), exec_generator, RNS::Type::Destination::ALLOW_ALL,
			std::set<RNS::Bytes>(), false
		);
	}

	void Transport::announce() {
		_destination.announce();
	}

	RNS::Link Transport::connect(const RNS::Bytes& destinationHash, double timeout) {
		RNS::Identity remote = RNS::Identity::recall(destinationHash);
		if (!remote) {
			// Behind a transport hop (boundary-mode uplinks) peer announces
			// do not propagate to leaf clients — but path requests do, and
			// the path response carries the announce data. Ask the network
			// instead of waiting for an announce that never comes; the
			// next cycle's recall then succeeds.
			throw Error(
				"no announced identity known for " + destinationHash.toHex() +
				" (" + requestPathThrottled(destinationHash) + ")"
			);
		}
		// A recalled identity with an expired path: microReticulum's
		// Link::initiate() sends the link request without checking path
		// existence and never requests a path, so the dial would time out
		// every cycle without ever asking the network. Ask; the next
		// cycle dials over the resolved path.
		if (!RNS::Transport::has_path(destinationHash)) {
			throw Error(
				"path to peer " + destinationHash.toHex() +
				" expired (" + requestPathThrottled(destinationHash) + ")"
			);
		}
		RNS::Destination destination(
			remote,
			RNS::Type::Destination::OUT,
			RNS::Type::Destination::SINGLE,
			"rrcp",
			"transport"
		);
		RNS::Link link(destination, [](RNS::Link& established) {
			if (g_active) {
				g_active->outboundEstablished(established);
			}
		});
		const double deadline = RNS::Utilities::OS::time() + timeout;
		while (!link || link.status() != RNS::Type::Link::ACTIVE) {
			_reticulum->loop();
			if (RNS::Utilities::OS::time() > deadline) {
				if (link && link.status() != RNS::Type::Link::CLOSED) {
					link.teardown();
				}
				throw Error("link to " + destinationHash.toHex() + " did not establish");
			}
			RNS::Utilities::OS::sleep(0.02);
		}
		return link;
	}

	void Transport::inboundLinkEstablished(RNS::Link& link) {
		links.push_back(link);
		_lastInboundLink = link;
		RNS::Identity remote = link.get_remote_identity();
		events.push_back({ "link-established", remote ? remote.hash().toHex() : "" });
		link.set_link_closed_callback([](RNS::Link& closed) {
			if (g_active) {
				g_active->linkClosed(closed);
			}
		});
		link.set_resource_strategy(RNS::Type::Link::ACCEPT_APP);
		// ACCEPT_APP links need a resource callback to be SET (the C++
		// port's callback returns void and accepts when set); every §4.1
		// link accepts any resource its peer offers (the envelope's §8
		// ingest bound still applies at spool receive)
		link.set_resource_callback([](const RNS::ResourceAdvertisement&) {});
		link.set_resource_concluded_callback([](const RNS::Resource& resource) {
			if (g_active) {
				g_active->resourceConcluded(resource);
			}
		});
	}

	void Transport::outboundEstablished(RNS::Link& link) {
		links.push_back(link);
		events.push_back({ "link-established", _identity.hash().toHex() });
		link.set_link_closed_callback([](RNS::Link& closed) {
			if (g_active) {
				g_active->linkClosed(closed);
			}
		});
		link.set_resource_strategy(RNS::Type::Link::ACCEPT_APP);
		link.set_resource_callback([](const RNS::ResourceAdvertisement&) {});
		// attest our identity so the peer can authorize caps against it
		link.identify(_identity);
	}

	void Transport::linkClosed(RNS::Link& closed) {
		// prune a dead link so the daemon reconnects instead of draining
		// into it forever (observed live: a restarted gateway left the
		// peer holding a stale link and jobs stalled in tx/)
		links.erase(
			std::remove_if(links.begin(), links.end(), [&](const RNS::Link& link) {
				return link.link_id() == closed.link_id();
			}),
			links.end()
		);
		events.push_back({ "link-closed", "" });
	}

	RNS::Bytes Transport::remoteDestinationHash(RNS::Link& link) const {
		RNS::Identity remote = link.get_remote_identity();
		if (!remote) {
			return RNS::Bytes();
		}
		try {
			return RNS::Destination::hash_from_name_and_identity("rrcp.transport", remote);
		} catch (const std::exception&) {
			return RNS::Bytes();
		}
	}

	std::string Transport::ingest(const RNS::Bytes& data) {
		try {
			Envelope envelope = _spool->receive(fromRns(data));
			events.push_back({ "received", envelope.id() });
			return envelope.id();
		} catch (const Error&) {
			events.push_back({ "malformed", "" });
			return "";
		}
	}

	std::vector<Receipt> Transport::dispatch(const Rrcp::Bytes& senderHash, const Rrcp::Bytes& senderDestinationHash) {
		if (_dispatcher == nullptr) {
			return {};
		}
		return _dispatcher->processRx("-", -1, senderHash, senderDestinationHash);
	}

	std::string Transport::execRequest(
		const RNS::Bytes& data,
		const RNS::Bytes& linkId,
		const RNS::Identity& remoteIdentity
	) {
		// handle a small control job pushed via link.request (§4.1)
		Rrcp::Bytes senderHash;
		if (remoteIdentity) {
			senderHash = fromRns(remoteIdentity.hash());
		}
		RNS::Bytes senderDestinationHash;
		for (RNS::Link& link : links) {
			if (link.link_id() == linkId) {
				senderDestinationHash = remoteDestinationHash(link);
				break;
			}
		}
		std::string envelopeId = ingest(data);
		if (envelopeId.empty()) {
			return "rejected:malformed";
		}
		std::vector<Receipt> receipts = dispatch(
			senderHash, fromRns(senderDestinationHash)
		);
		if (_spool != nullptr) {
			emitAcknowledgements(*_spool, receipts, _identity.hash().toHex(), RECORD_TTL, timeNow());
		}
		if (!receipts.empty() && receipts[0].status == "delivered") {
			return "accepted:" + envelopeId;
		}
		std::string reason = !receipts.empty() && !receipts[0].reason.empty()
			? receipts[0].reason : "pending";
		return "rejected:" + reason + ":" + envelopeId;
	}

	void Transport::resourceConcluded(const RNS::Resource& resource) {
		if (resource.status() != RNS::Type::Resource::COMPLETE) {
			events.push_back({ "resource-failed", "" });
			return;
		}
		RNS::Link link = _lastInboundLink;
		RNS::Bytes senderDestinationHash;
		Rrcp::Bytes senderHash;
		if (link) {
			RNS::Identity remote = link.get_remote_identity();
			if (remote) {
				senderHash = fromRns(remote.hash());
			}
			senderDestinationHash = remoteDestinationHash(link);
		}
		std::string envelopeId = ingest(resource.data());
		if (!envelopeId.empty()) {
			std::vector<Receipt> receipts = dispatch(
				senderHash, fromRns(senderDestinationHash)
			);
			if (_spool != nullptr) {
				emitAcknowledgements(*_spool, receipts, _identity.hash().toHex(), RECORD_TTL, timeNow());
			}
		}
	}

	RNS::Bytes Transport::requestExec(RNS::Link& link, const RNS::Bytes& data, double timeout) {
		// send a small job over link.request(); returns the response bytes
		g_request_done = false;
		g_request_response = RNS::Bytes();
		try {
			link.request(
				RNS::Bytes(EXEC_PATH), data,
				[](const RNS::RequestReceipt& receipt) { on_request_response(receipt); },
				[](const RNS::RequestReceipt& receipt) { on_request_failed(receipt); },
				(RNS::RequestReceipt::Callbacks::progress)nullptr,
				timeout
			);
		} catch (const std::exception&) {
			return RNS::Bytes();
		}
		const double deadline = RNS::Utilities::OS::time() + timeout + 5;
		while (!g_request_done) {
			_reticulum->loop();
			if (RNS::Utilities::OS::time() > deadline) {
				break;
			}
			RNS::Utilities::OS::sleep(0.02);
		}
		return g_request_response;
	}

	std::vector<std::string> Transport::drain(RNS::Link& link, double timeout) {
		if (_draining) {
			return {};
		}
		_draining = true;
		try {
			std::vector<std::string> sent = drainLocked(link, timeout);
			_draining = false;
			return sent;
		} catch (...) {
			_draining = false;
			throw;
		}
	}

	std::vector<std::string> Transport::drainLocked(RNS::Link& link, double timeout) {
		if (!g_active) {
			return {};
		}
		g_active = this;
		{
			RNS::Bytes remoteHash = remoteDestinationHash(link);
			std::string remoteHex = remoteHash ? remoteHash.toHex() : "";
			uint32_t now = timeNow();
			std::vector<Envelope> expired = _spool->purgeExpired(now);
			for (const auto& envelope : expired) {
				if (envelope.hasFlag("report-del")) {
					_spool->enqueue(
						buildReport(envelope, "expired", _identity.hash().toHex(), RECORD_TTL, now)
					);
				}
			}
			std::vector<std::string> sent;
			uint32_t aSent = 0;
			for (const auto& job : _spool->jobs("tx")) {
				const Envelope& envelope = job.first;
				const std::string& path = job.second;
				if (!remoteHex.empty() && envelope.fields.at("dst") != remoteHex) {
					continue;
				}
				if (!isGradeEligible(envelope.grade(), _maxGrade)) {
					continue;
				}
				// Drain fairness: grade-A is capped per pass (see
				// drainBudgetAllows) so the pass reaches grade G.
				if (!drainBudgetAllows(envelope.grade(), aSent)) {
					continue;
				}
				RNS::Bytes data = toRns(_spool->fs()->readFile(path));
				if (_maxBytes >= 0 && (int64_t)data.size() > _maxBytes) {
					continue;
				}
				if (data.size() <= SMALL_JOB_BYTES) {
					RNS::Bytes ack = requestExec(link, data, timeout);
					if (!ack || !startsWith(ack, "accepted:")) {
						continue;
					}
					if (envelope.grade() == "A") {
						aSent += 1;
					}
					// the synchronous request ack is itself the acceptance
					// (§4.1); no custody copy needed regardless of flags
					_spool->fs()->remove(path);
				} else {
					g_resource_done = false;
					g_resource_complete = false;
					RNS::Resource resource(
						data, link, true, true, on_resource_concluded_send, nullptr, timeout
					);
					const double deadline = RNS::Utilities::OS::time() + timeout;
					while (!g_resource_done) {
						_reticulum->loop();
						if (RNS::Utilities::OS::time() > deadline) {
							break;
						}
						RNS::Utilities::OS::sleep(0.02);
					}
					if (!g_resource_complete) {
						continue;
					}
					if (envelope.hasFlag("custody")) {
						// the receiver's CCS (§4.2) clears the custody copy
						// once the job lands; until then it is retained here
						_spool->toCustody(envelope);
					} else {
						_spool->fs()->remove(path);
					}
				}
				sent.push_back(envelope.id());
				events.push_back({ "sent", envelope.id() });
			}
			return sent;
		}
	}

	std::vector<Envelope> Transport::retryCustody(uint32_t timeout) {
		// custody jobs unacknowledged past the retry timeout requeue (§4.2);
		// no link is needed to requeue them
		if (_spool == nullptr) {
			return {};
		}
		return _spool->retryStaleCustody(timeNow(), timeout != 0 ? timeout : _custodyRetry);
	}

	std::string Transport::requestPathThrottled(const RNS::Bytes& destinationHash) {
		// Path requests are proof-of-work stamped on RNS >= 1.6.2, so a
		// peer whose path is unknown re-asks at most once per window
		// instead of on every dial cycle.
		const std::string key = destinationHash.toHex();
		const double now = RNS::Utilities::OS::time();
		const double last = _pathRequests.count(key) ? _pathRequests.at(key) : -1.0;
		if (now - last < PATH_REQUEST_WINDOW) {
			return "path request pending";
		}
		_pathRequests[key] = now;
		RNS::Transport::request_path(destinationHash);
		return "path requested";
	}

	uint32_t Transport::timeNow() const {
		return _now >= 0 ? uint32_t(_now) : uint32_t(RNS::Utilities::OS::time());
	}

	bool drainBudgetAllows(const std::string& grade, uint32_t aSent) {
		return grade != "A" || aSent < A_GRADE_BUDGET;
	}

}
