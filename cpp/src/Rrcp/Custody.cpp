/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "Custody.h"

#include <random>

#include "Bytes.h"

namespace Rrcp {

	namespace {

		bool isHexRun(const std::string& text, size_t length) {
			if (text.size() != length) {
				return false;
			}
			for (char ch : text) {
				if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) {
					return false;
				}
			}
			return true;
		}

		std::string textOf(const Bytes& payload) {
			// administrative payloads are ASCII lines
			return std::string(payload.begin(), payload.end());
		}

		// Random 8-hex record id (the Python uuid4().hex[:8]).
		std::string randomJobIdInternal() {
			static std::random_device device;
			char out[9];
			std::snprintf(out, sizeof(out), "%08x", device() & 0xffffffffu);
			return std::string(out);
		}

	}

	std::string randomJobId() {
		static std::random_device device;
		char out[9];
		std::snprintf(out, sizeof(out), "%08x", device() & 0xffffffffu);
		return std::string(out);
	}

	bool isValidJobId(const std::string& id) {
		return isHexRun(id, 8);
	}

	bool isValidHash32(const std::string& hash) {
		return isHexRun(hash, 32);
	}

	Bytes ccsPayload(
		const std::vector<std::string>& accepted,
		const std::vector<std::pair<std::string, std::string>>& rejected
	) {
		std::string out;
		if (!accepted.empty()) {
			out += "accepted=";
			for (size_t i = 0; i < accepted.size(); i++) {
				if (i) {
					out += ",";
				}
				out += accepted[i];
			}
			out += "\n";
		}
		if (!rejected.empty()) {
			out += "rejected=";
			for (size_t i = 0; i < rejected.size(); i++) {
				if (i) {
					out += ",";
				}
				out += rejected[i].first + ":" + rejected[i].second;
			}
			out += "\n";
		}
		return Bytes(out.begin(), out.end());
	}

	CcsSignal parseCcs(const Bytes& payload) {
		CcsSignal signal;
		std::string text = textOf(payload);
		size_t start = 0;
		while (start <= text.size()) {
			size_t end = text.find('\n', start);
			if (end == std::string::npos) {
				end = text.size();
			}
			std::string line = text.substr(start, end - start);
			start = end + 1;
			size_t eq = line.find('=');
			if (eq == std::string::npos) {
				continue;
			}
			std::string key = line.substr(0, eq);
			std::string value = line.substr(eq + 1);
			if (key == "accepted") {
				size_t cursor = 0;
				while (cursor <= value.size()) {
					size_t comma = value.find(',', cursor);
					if (comma == std::string::npos) {
						comma = value.size();
					}
					std::string token = value.substr(cursor, comma - cursor);
					cursor = comma + 1;
					if (isValidJobId(token)) {
						signal.accepted.push_back(token);
					}
					if (comma == value.size()) {
						break;
					}
				}
			} else if (key == "rejected") {
				size_t cursor = 0;
				while (cursor <= value.size()) {
					size_t comma = value.find(',', cursor);
					if (comma == std::string::npos) {
						comma = value.size();
					}
					std::string token = value.substr(cursor, comma - cursor);
					cursor = comma + 1;
					size_t colon = token.find(':');
					if (colon != std::string::npos) {
						std::string jobId = token.substr(0, colon);
						std::string reason = token.substr(colon + 1);
						if (isValidJobId(jobId) && !reason.empty()) {
							signal.rejected.push_back({ jobId, reason });
						}
					}
					if (comma == value.size()) {
						break;
					}
				}
			}
			if (end == text.size()) {
				break;
			}
		}
		return signal;
	}

	Bytes reportPayload(const std::string& jobId, const std::string& statusToken) {
		std::string line = "job=" + jobId + " status=" + statusToken + "\n";
		return Bytes(line.begin(), line.end());
	}

	Envelope buildRecord(
		const std::string& cmd,
		const std::string& identityHash,
		const std::string& dstHash,
		const Bytes& payload,
		uint32_t created,
		uint32_t ttl,
		const std::string& recordId
	) {
		std::map<std::string, std::string> fields;
		fields["v"] = "1";
		fields["id"] = recordId.empty() ? randomJobIdInternal() : recordId;
		fields["grade"] = "0";
		fields["src"] = identityHash;
		fields["dst"] = dstHash;
		fields["created"] = std::to_string(created);
		fields["ttl"] = std::to_string(ttl);
		fields["cmd"] = cmd;
		fields["cap"] = INFRASTRUCTURE_CAP;
		return Envelope(fields, payload);
	}

	Envelope buildReport(
		const Envelope& job,
		const std::string& statusToken,
		const std::string& identityHash,
		uint32_t ttl,
		uint32_t now
	) {
		return buildRecord(
			"rrcp-report",
			identityHash,
			job.fields.at("src"),
			reportPayload(job.id(), statusToken),
			now,
			ttl
		);
	}

	std::vector<Envelope> emitAcknowledgements(
		Spool& spool,
		const std::vector<Receipt>& receipts,
		const std::string& identityHash,
		uint32_t ttl,
		uint32_t now
	) {
		// CCS groups keyed by sender destination hex, preserving the
		// Python dict-of-lists semantics
		std::map<std::string, std::pair<std::vector<std::string>,
			std::vector<std::pair<std::string, std::string>>>> groups;
		std::vector<Envelope> envelopes;
		for (const auto& receipt : receipts) {
			if (isInfrastructureCommand(receipt.cmd)) {
				continue;
			}
			if (!isValidHash32(receipt.src)) {
				// malformed ingest junk (§4.3): no sender to acknowledge
				continue;
			}
			std::string dstHex = receipt.senderDestinationHash.empty()
				? receipt.src
				: bytesToHex(receipt.senderDestinationHash);
			if (receipt.custody) {
				auto& group = groups[dstHex];
				if (receipt.status == "delivered") {
					group.first.push_back(receipt.id);
				} else {
					group.second.push_back({ receipt.id, receipt.reason.empty() ? receipt.status : receipt.reason });
				}
			}
			if (receipt.reportDelivery && receipt.status == "delivered") {
				envelopes.push_back(
					buildRecord(
						"rrcp-report", identityHash, dstHex,
						reportPayload(receipt.id, "delivered"), now, ttl
					)
				);
			}
			if (receipt.reportDeletion && receipt.status == "expired") {
				envelopes.push_back(
					buildRecord(
						"rrcp-report", identityHash, dstHex,
						reportPayload(receipt.id, "expired"), now, ttl
					)
				);
			}
		}
		for (const auto& entry : groups) {
			envelopes.push_back(
				buildRecord(
					"rrcp-ccs", identityHash, entry.first,
					ccsPayload(entry.second.first, entry.second.second), now, ttl
				)
			);
		}
		for (auto& envelope : envelopes) {
			spool.enqueue(envelope);
		}
		return envelopes;
	}

}
