/*
 * RRCP C++ port — hop-by-hop custody acknowledgements (§4.2, §3.1).
 * Mirrors the canonical Python tests/test_custody.py (payload codecs,
 * record builders, and emission grouping; spool custody-queue mechanics
 * are already covered by test_spool).
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "unity.h"

#include "TestUtil.h"

namespace {

	const uint32_t NOW = 1795680000;

	Rrcp::Bytes payloadOf(const char* text) {
		return RrcpTest::bytesOf(text);
	}

	std::string identityHex(int seed = 1) {
		Rrcp::Bytes id;
		for (int i = 0; i < 16; i++) {
			id.push_back((uint8_t)(seed + i));
		}
		return Rrcp::bytesToHex(id);
	}

	std::string peerHex(int seed = 3) {
		return identityHex(seed);
	}

	Rrcp::Receipt receipt(
		const std::string& id,
		const std::string& src,
		const std::string& status,
		const std::string& reason = "",
		const std::string& cmd = "sync-delta",
		bool custody = true,
		bool reportDeliv = false,
		bool reportDel = false,
		const Rrcp::Bytes& senderDestinationHash = {}
	) {
		Rrcp::Receipt out;
		out.id = id;
		out.src = src;
		out.status = status;
		out.reason = reason;
		out.cmd = cmd;
		out.custody = custody;
		out.reportDelivery = reportDeliv;
		out.reportDeletion = reportDel;
		out.senderDestinationHash = senderDestinationHash;
		return out;
	}

}

void setUp(void) {}
void tearDown(void) {}

void test_accepted_and_rejected_lines(void) {
	Rrcp::Bytes payload = Rrcp::ccsPayload(
		{ "019a4f12", "019a4f13" }, { { "019a4f14", "cap-denied" } }
	);
	Rrcp::Bytes expected = payloadOf("accepted=019a4f12,019a4f13\nrejected=019a4f14:cap-denied\n");
	TEST_ASSERT_EQUAL_INT(expected.size(), payload.size());
	TEST_ASSERT_EQUAL_HEX8_ARRAY(expected.data(), payload.data(), payload.size());
}

void test_accepted_only(void) {
	Rrcp::Bytes payload = Rrcp::ccsPayload({ "019a4f12" }, {});
	Rrcp::Bytes expected = payloadOf("accepted=019a4f12\n");
	TEST_ASSERT_EQUAL_INT(expected.size(), payload.size());
	TEST_ASSERT_EQUAL_HEX8_ARRAY(expected.data(), payload.data(), payload.size());
}

void test_empty_record_has_no_lines(void) {
	TEST_ASSERT_EQUAL_INT(0, Rrcp::ccsPayload({}, {}).size());
}

void test_parse_round_trip(void) {
	Rrcp::Bytes payload = Rrcp::ccsPayload({ "019a4f12" }, { { "019a4f14", "cap-denied" } });
	Rrcp::CcsSignal signal = Rrcp::parseCcs(payload);
	TEST_ASSERT_EQUAL_INT(1, signal.accepted.size());
	TEST_ASSERT_EQUAL_STRING("019a4f12", signal.accepted[0].c_str());
	TEST_ASSERT_EQUAL_INT(1, signal.rejected.size());
	TEST_ASSERT_EQUAL_STRING("019a4f14", signal.rejected[0].first.c_str());
	TEST_ASSERT_EQUAL_STRING("cap-denied", signal.rejected[0].second.c_str());
}

void test_parse_skips_malformed_entries(void) {
	Rrcp::CcsSignal signal = Rrcp::parseCcs(payloadOf("accepted=x\nrejected=nocolon,019a4f14:expired\n"));
	TEST_ASSERT_EQUAL_INT(0, signal.accepted.size());
	TEST_ASSERT_EQUAL_INT(1, signal.rejected.size());
	TEST_ASSERT_EQUAL_STRING("019a4f14", signal.rejected[0].first.c_str());
	TEST_ASSERT_EQUAL_STRING("expired", signal.rejected[0].second.c_str());
}

void test_report_payload(void) {
	Rrcp::Bytes payload = Rrcp::reportPayload("019a4f12", "delivered");
	Rrcp::Bytes expected = payloadOf("job=019a4f12 status=delivered\n");
	TEST_ASSERT_EQUAL_INT(expected.size(), payload.size());
	TEST_ASSERT_EQUAL_HEX8_ARRAY(expected.data(), payload.data(), payload.size());
}

void test_job_and_hash_validation(void) {
	TEST_ASSERT_TRUE(Rrcp::isValidJobId("019a4f12"));
	TEST_ASSERT_FALSE(Rrcp::isValidJobId("garbage-job"));
	TEST_ASSERT_TRUE(Rrcp::isValidHash32(peerHex()));
	TEST_ASSERT_FALSE(Rrcp::isValidHash32("-"));
}

void test_build_record(void) {
	Rrcp::Envelope envelope = Rrcp::buildRecord(
		"rrcp-ccs", identityHex(), peerHex(4),
		Rrcp::ccsPayload({ "019a4f12" }, {}), NOW, Rrcp::RECORD_TTL, "cc000001"
	);
	TEST_ASSERT_EQUAL_STRING("rrcp-ccs", envelope.cmd().c_str());
	TEST_ASSERT_EQUAL_STRING("0", envelope.grade().c_str());
	TEST_ASSERT_EQUAL_STRING(identityHex().c_str(), envelope.fields.at("src").c_str());
	TEST_ASSERT_EQUAL_STRING(peerHex(4).c_str(), envelope.fields.at("dst").c_str());
	TEST_ASSERT_EQUAL_STRING(Rrcp::INFRASTRUCTURE_CAP, envelope.fields.at("cap").c_str());
	TEST_ASSERT_EQUAL_STRING("cc000001", envelope.id().c_str());
	TEST_ASSERT_EQUAL_UINT32(NOW, envelope.created());
	TEST_ASSERT_EQUAL_UINT32(Rrcp::RECORD_TTL, envelope.ttl());
	TEST_ASSERT_TRUE(envelope.serialize().size() > 0);
}

void test_build_report_addresses_the_original_sender(void) {
	std::map<std::string, std::string> fields = {
		{ "v", "1" },
		{ "id", "019a4f12" },
		{ "grade", "G" },
		{ "src", peerHex() },
		{ "dst", "8f3a1c9b2e4d7011aabbccddeeff0011" },
		{ "created", "1795679520" },
		{ "ttl", "3628800" },
		{ "cmd", "sync-delta" },
		{ "cap", "none" },
	};
	Rrcp::Envelope job(fields, {});
	Rrcp::Envelope report = Rrcp::buildReport(job, "expired", identityHex(), Rrcp::RECORD_TTL, NOW);
	TEST_ASSERT_EQUAL_STRING("rrcp-report", report.cmd().c_str());
	TEST_ASSERT_EQUAL_STRING(peerHex().c_str(), report.fields.at("dst").c_str());
	Rrcp::Bytes expected = payloadOf("job=019a4f12 status=expired\n");
	TEST_ASSERT_EQUAL_INT(expected.size(), report.payload.size());
	TEST_ASSERT_EQUAL_HEX8_ARRAY(expected.data(), report.payload.data(), report.payload.size());
	TEST_ASSERT_EQUAL_STRING("1795680000", report.fields.at("created").c_str());
}

void test_emission(void) {
	RrcpTest::TempDir tmp;
	Rrcp::PosixFs fs;
	Rrcp::Spool spool(&fs, Rrcp::joinPath(tmp.path(), "spool"));

	// custody delivered → one accepted CCS addressed to the sender's
	// transport destination hash
	Rrcp::Bytes peerDst = RrcpTest::hexBytes(peerHex(4));
	std::vector<Rrcp::Envelope> envelopes = Rrcp::emitAcknowledgements(
		spool,
		{ receipt("019a4f12", peerHex(), "delivered", "", "sync-delta", true, false, false, peerDst) },
		identityHex(),
		Rrcp::RECORD_TTL,
		NOW
	);
	TEST_ASSERT_EQUAL_INT(1, envelopes.size());
	TEST_ASSERT_EQUAL_STRING("rrcp-ccs", envelopes[0].cmd().c_str());
	TEST_ASSERT_EQUAL_STRING("0", envelopes[0].grade().c_str());
	TEST_ASSERT_EQUAL_STRING(identityHex().c_str(), envelopes[0].fields.at("src").c_str());
	TEST_ASSERT_EQUAL_STRING(peerHex(4).c_str(), envelopes[0].fields.at("dst").c_str());
	Rrcp::Bytes expected = payloadOf("accepted=019a4f12\n");
	TEST_ASSERT_EQUAL_INT(expected.size(), envelopes[0].payload.size());
	TEST_ASSERT_EQUAL_HEX8_ARRAY(expected.data(), envelopes[0].payload.data(), expected.size());
	TEST_ASSERT_EQUAL_STRING(Rrcp::INFRASTRUCTURE_CAP, envelopes[0].fields.at("cap").c_str());

	// ...and the record landed in the tx/ queue
	TEST_ASSERT_EQUAL_INT(1, spool.jobs("tx").size());
}

void test_rejections_listed_with_reason(void) {
	RrcpTest::TempDir tmp;
	Rrcp::PosixFs fs;
	Rrcp::Spool spool(&fs, Rrcp::joinPath(tmp.path(), "spool"));
	Rrcp::Bytes peerDst = RrcpTest::hexBytes(peerHex(4));
	std::vector<Rrcp::Envelope> envelopes = Rrcp::emitAcknowledgements(
		spool,
		{
			receipt("019a4f12", peerHex(), "delivered", "", "sync-delta", true, false, false, peerDst),
			receipt("019a4f13", peerHex(), "rejected", "cap-denied", "sync-delta", true, false, false, peerDst),
		},
		identityHex(), Rrcp::RECORD_TTL, NOW
	);
	TEST_ASSERT_EQUAL_INT(1, envelopes.size());
	Rrcp::Bytes expected = payloadOf("accepted=019a4f12\nrejected=019a4f13:cap-denied\n");
	TEST_ASSERT_EQUAL_INT(expected.size(), envelopes[0].payload.size());
	TEST_ASSERT_EQUAL_HEX8_ARRAY(expected.data(), envelopes[0].payload.data(), expected.size());
}

void test_one_ccs_per_sender(void) {
	RrcpTest::TempDir tmp;
	Rrcp::PosixFs fs;
	Rrcp::Spool spool(&fs, Rrcp::joinPath(tmp.path(), "spool"));
	Rrcp::Bytes dst3 = RrcpTest::hexBytes(peerHex(3));
	Rrcp::Bytes dst5 = RrcpTest::hexBytes(peerHex(5));
	std::vector<Rrcp::Envelope> envelopes = Rrcp::emitAcknowledgements(
		spool,
		{
			receipt("019a4f12", peerHex(3), "delivered", "", "sync-delta", true, false, false, dst3),
			receipt("019a4f13", peerHex(3), "delivered", "", "sync-delta", true, false, false, dst3),
			receipt("019a4f14", peerHex(5), "delivered", "", "sync-delta", true, false, false, dst5),
		},
		identityHex(), Rrcp::RECORD_TTL, NOW
	);
	TEST_ASSERT_EQUAL_INT(2, envelopes.size());
	std::map<std::string, Rrcp::Bytes> payloads;
	for (const auto& envelope : envelopes) {
		payloads[envelope.fields.at("dst")] = envelope.payload;
	}
	Rrcp::Bytes expected3 = payloadOf("accepted=019a4f12,019a4f13\n");
	Rrcp::Bytes expected5 = payloadOf("accepted=019a4f14\n");
	TEST_ASSERT_EQUAL_INT(expected3.size(), payloads[peerHex(3)].size());
	TEST_ASSERT_EQUAL_HEX8_ARRAY(expected3.data(), payloads[peerHex(3)].data(), expected3.size());
	TEST_ASSERT_EQUAL_INT(expected5.size(), payloads[peerHex(5)].size());
	TEST_ASSERT_EQUAL_HEX8_ARRAY(expected5.data(), payloads[peerHex(5)].data(), expected5.size());
}

void test_non_custody_jobs_get_no_ccs(void) {
	RrcpTest::TempDir tmp;
	Rrcp::PosixFs fs;
	Rrcp::Spool spool(&fs, Rrcp::joinPath(tmp.path(), "spool"));
	Rrcp::Bytes peerDst = RrcpTest::hexBytes(peerHex(4));
	std::vector<Rrcp::Envelope> envelopes = Rrcp::emitAcknowledgements(
		spool,
		{ receipt("019a4f12", peerHex(), "delivered", "", "sync-delta", false, false, false, peerDst) },
		identityHex(), Rrcp::RECORD_TTL, NOW
	);
	TEST_ASSERT_EQUAL_INT(0, envelopes.size());
}

void test_infrastructure_records_never_acknowledged(void) {
	// a CCS answered with another CCS would recurse forever
	RrcpTest::TempDir tmp;
	Rrcp::PosixFs fs;
	Rrcp::Spool spool(&fs, Rrcp::joinPath(tmp.path(), "spool"));
	Rrcp::Bytes peerDst = RrcpTest::hexBytes(peerHex(4));
	std::vector<Rrcp::Envelope> envelopes = Rrcp::emitAcknowledgements(
		spool,
		{ receipt("019a4f12", peerHex(), "delivered", "", "rrcp-ccs", true, false, false, peerDst) },
		identityHex(), Rrcp::RECORD_TTL, NOW
	);
	TEST_ASSERT_EQUAL_INT(0, envelopes.size());
}

void test_malformed_receipts_skipped(void) {
	RrcpTest::TempDir tmp;
	Rrcp::PosixFs fs;
	Rrcp::Spool spool(&fs, Rrcp::joinPath(tmp.path(), "spool"));
	std::vector<Rrcp::Envelope> envelopes = Rrcp::emitAcknowledgements(
		spool,
		{ receipt("garbage-job", "-", "rejected") },
		identityHex(), Rrcp::RECORD_TTL, NOW
	);
	TEST_ASSERT_EQUAL_INT(0, envelopes.size());
}

void test_fallback_addresses_sender_identity(void) {
	// self-attested physical-media bearer: no transport destination
	// hash, so the record targets the sender identity hash (§4.3)
	RrcpTest::TempDir tmp;
	Rrcp::PosixFs fs;
	Rrcp::Spool spool(&fs, Rrcp::joinPath(tmp.path(), "spool"));
	std::vector<Rrcp::Envelope> envelopes = Rrcp::emitAcknowledgements(
		spool,
		{ receipt("019a4f12", peerHex(), "delivered") },
		identityHex(), Rrcp::RECORD_TTL, NOW
	);
	TEST_ASSERT_EQUAL_INT(1, envelopes.size());
	TEST_ASSERT_EQUAL_STRING(peerHex().c_str(), envelopes[0].fields.at("dst").c_str());
}

void test_report_deliv_emits_delivery_report(void) {
	RrcpTest::TempDir tmp;
	Rrcp::PosixFs fs;
	Rrcp::Spool spool(&fs, Rrcp::joinPath(tmp.path(), "spool"));
	Rrcp::Bytes peerDst = RrcpTest::hexBytes(peerHex(4));
	std::vector<Rrcp::Envelope> envelopes = Rrcp::emitAcknowledgements(
		spool,
		{ receipt("019a4f12", peerHex(), "delivered", "", "sync-delta", false, true, false, peerDst) },
		identityHex(), Rrcp::RECORD_TTL, NOW
	);
	TEST_ASSERT_EQUAL_INT(1, envelopes.size());
	TEST_ASSERT_EQUAL_STRING("rrcp-report", envelopes[0].cmd().c_str());
	Rrcp::Bytes expected = payloadOf("job=019a4f12 status=delivered\n");
	TEST_ASSERT_EQUAL_INT(expected.size(), envelopes[0].payload.size());
	TEST_ASSERT_EQUAL_HEX8_ARRAY(expected.data(), envelopes[0].payload.data(), expected.size());
}

void test_report_del_emits_deletion_report_on_expiry(void) {
	RrcpTest::TempDir tmp;
	Rrcp::PosixFs fs;
	Rrcp::Spool spool(&fs, Rrcp::joinPath(tmp.path(), "spool"));
	Rrcp::Bytes peerDst = RrcpTest::hexBytes(peerHex(4));
	std::vector<Rrcp::Envelope> envelopes = Rrcp::emitAcknowledgements(
		spool,
		{ receipt("019a4f12", peerHex(), "expired", "", "sync-delta", true, false, true, peerDst) },
		identityHex(), Rrcp::RECORD_TTL, NOW
	);
	TEST_ASSERT_EQUAL_INT(2, envelopes.size());  // CCS + report
	const Rrcp::Envelope* report = nullptr;
	for (const auto& envelope : envelopes) {
		if (envelope.cmd() == "rrcp-report") {
			report = &envelope;
		}
	}
	TEST_ASSERT_NOT_NULL(report);
	Rrcp::Bytes expected = payloadOf("job=019a4f12 status=expired\n");
	TEST_ASSERT_EQUAL_INT(expected.size(), report->payload.size());
	TEST_ASSERT_EQUAL_HEX8_ARRAY(expected.data(), report->payload.data(), expected.size());
}

void test_expired_without_report_del_still_gets_ccs(void) {
	RrcpTest::TempDir tmp;
	Rrcp::PosixFs fs;
	Rrcp::Spool spool(&fs, Rrcp::joinPath(tmp.path(), "spool"));
	Rrcp::Bytes peerDst = RrcpTest::hexBytes(peerHex(4));
	std::vector<Rrcp::Envelope> envelopes = Rrcp::emitAcknowledgements(
		spool,
		{ receipt("019a4f12", peerHex(), "expired", "", "sync-delta", true, false, false, peerDst) },
		identityHex(), Rrcp::RECORD_TTL, NOW
	);
	TEST_ASSERT_EQUAL_INT(1, envelopes.size());
	TEST_ASSERT_EQUAL_STRING("rrcp-ccs", envelopes[0].cmd().c_str());
	Rrcp::Bytes expected = payloadOf("rejected=019a4f12:expired\n");
	TEST_ASSERT_EQUAL_INT(expected.size(), envelopes[0].payload.size());
	TEST_ASSERT_EQUAL_HEX8_ARRAY(expected.data(), envelopes[0].payload.data(), expected.size());
}

void test_report_deliv_not_emitted_for_expired(void) {
	RrcpTest::TempDir tmp;
	Rrcp::PosixFs fs;
	Rrcp::Spool spool(&fs, Rrcp::joinPath(tmp.path(), "spool"));
	Rrcp::Bytes peerDst = RrcpTest::hexBytes(peerHex(4));
	std::vector<Rrcp::Envelope> envelopes = Rrcp::emitAcknowledgements(
		spool,
		{ receipt("019a4f12", peerHex(), "expired", "", "sync-delta", false, true, false, peerDst) },
		identityHex(), Rrcp::RECORD_TTL, NOW
	);
	TEST_ASSERT_EQUAL_INT(0, envelopes.size());
}

int main(void) {
	UNITY_BEGIN();
	RUN_TEST(test_accepted_and_rejected_lines);
	RUN_TEST(test_accepted_only);
	RUN_TEST(test_empty_record_has_no_lines);
	RUN_TEST(test_parse_round_trip);
	RUN_TEST(test_parse_skips_malformed_entries);
	RUN_TEST(test_report_payload);
	RUN_TEST(test_job_and_hash_validation);
	RUN_TEST(test_build_record);
	RUN_TEST(test_build_report_addresses_the_original_sender);
	RUN_TEST(test_emission);
	RUN_TEST(test_rejections_listed_with_reason);
	RUN_TEST(test_one_ccs_per_sender);
	RUN_TEST(test_non_custody_jobs_get_no_ccs);
	RUN_TEST(test_infrastructure_records_never_acknowledged);
	RUN_TEST(test_malformed_receipts_skipped);
	RUN_TEST(test_fallback_addresses_sender_identity);
	RUN_TEST(test_report_deliv_emits_delivery_report);
	RUN_TEST(test_report_del_emits_deletion_report_on_expiry);
	RUN_TEST(test_expired_without_report_del_still_gets_ccs);
	RUN_TEST(test_report_deliv_not_emitted_for_expired);
	return UNITY_END();
}
