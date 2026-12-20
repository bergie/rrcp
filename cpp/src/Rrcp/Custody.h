/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Hop-by-hop custody acknowledgements — SPEC.md §4.2, §3.1.
 *
 * Two administrative records ride the protocol itself:
 *
 * - ``cmd=rrcp-ccs`` (grade ``0``) — Compressed Custody Signals, emitted
 *   by a receiver after processing an inbound custody job so the sender
 *   can clear its ``custody/`` queue.
 * - ``cmd=rrcp-report`` (grade ``0``) — disposition reports for jobs that
 *   carry the ``report-deliv`` (delivery) or ``report-del`` (deletion)
 *   flags (§3.1).
 *
 * Both are infrastructure commands (§5): they need no user capability,
 * and they are never themselves acknowledged — a CCS answered with
 * another CCS would recurse forever.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#pragma once

#include "Dispatcher.h"
#include "Envelope.h"
#include "Spool.h"

namespace Rrcp {

	// One week, matching the §3.1 daemon default ttl for daemon-issued jobs.
	constexpr uint32_t RECORD_TTL = 604800;

	// Payload ``cap`` placeholder for administrative records.
	// Infrastructure commands skip Dacar verification by design (§5), so
	// no real grant is minted for them — but the header field itself is
	// required (§3.1).
	constexpr const char* INFRASTRUCTURE_CAP = "none";

	// True for an 8-character lowercase-hex job id.
	bool isValidJobId(const std::string& id);

	// A random 8-character lowercase-hex job id (the envelope id field).
	std::string randomJobId();

	// True for a 32-character lowercase-hex RNS identity hash.
	bool isValidHash32(const std::string& hash);

	// Serialize a Compressed Custody Signal record payload (§4.2).
	// ``accepted`` is a list of 8-hex job ids; ``rejected`` is a list of
	// ``(job_id, reason)`` pairs. Reason tokens are lowercase-hyphenated
	// (they come from the dispatcher pipeline), so no quoting is needed.
	// Empty lines are omitted.
	Bytes ccsPayload(
		const std::vector<std::string>& accepted,
		const std::vector<std::pair<std::string, std::string>>& rejected
	);

	struct CcsSignal {
		std::vector<std::string> accepted;
		std::vector<std::pair<std::string, std::string>> rejected;
	};

	// Parse a CCS payload. Malformed entries are skipped rather than
	// raising: a CCS is an administrative record, and dropping one id from
	// reconciliation only delays its custody cleanup until the next retry
	// cycle.
	CcsSignal parseCcs(const Bytes& payload);

	// Serialize one disposition report line (§3.1 REPORT_DELIVERY/DELETION).
	Bytes reportPayload(const std::string& jobId, const std::string& statusToken);

	// Build one administrative record envelope (grade ``0``, no flags).
	// *identityHash* and *dstHash* are the node's own identity hash and
	// the recipient's routable destination hash — bytes or hex strings.
	// *recordId* of empty draws a random 8-hex id.
	Envelope buildRecord(
		const std::string& cmd,
		const std::string& identityHash,
		const std::string& dstHash,
		const Bytes& payload,
		uint32_t created,
		uint32_t ttl,
		const std::string& recordId = ""
	);

	// Build a disposition report for an inbound *job* envelope.
	Envelope buildReport(
		const Envelope& job,
		const std::string& statusToken,
		const std::string& identityHash,
		uint32_t ttl = RECORD_TTL,
		uint32_t now = 0
	);

	// Turn dispatch receipts into CCS and disposition-report jobs.
	// Called by convergence layers after dispatching ``rx/`` jobs. Custody
	// receipts are grouped per sender destination into one CCS (§4.2 lists
	// several ids in a single record); disposition reports are per job.
	// Returns the enqueued envelopes. Infrastructure records never receive
	// acknowledgements of their own.
	std::vector<Envelope> emitAcknowledgements(
		Spool& spool,
		const std::vector<Receipt>& receipts,
		const std::string& identityHash,
		uint32_t ttl = RECORD_TTL,
		uint32_t now = 0
	);

}
