/*
 * RRCP C++ port — execution dispatcher pipeline (§5). Mirrors the
 * canonical Python tests/test_dispatcher.py (minus the threading test:
 * C++ dispatch runs on the caller's thread, phase 3 adds the daemon loop).
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "unity.h"

#include <cstdio>

#include "TestUtil.h"

#include <Dacar/Operation.h>

namespace {

	Rrcp::Bytes SALT;

	Rrcp::Bytes ownerKey() {
		Rrcp::Bytes out;
		(void)Rrcp::hexToBytes(
			"e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff0001020304050607", out
		);
		return out;
	}

	Rrcp::Bytes ownerHashBytes() {
		Rrcp::Bytes out;
		(void)Rrcp::hexToBytes("abd754a99553f44dd1d8c5dff43b00a4", out);
		return out;
	}

	Rrcp::Bytes ownerPubBytes() {
		Rrcp::Bytes out;
		(void)Rrcp::hexToBytes(
			"de8f149f39bde3c99971dc6141dda6afc1a185de14af7c52f702ff5aaaf51ae8", out
		);
		return out;
	}

	std::string peerHex(int seed = 3) {
		Rrcp::Bytes peer;
		for (int i = 0; i < 16; i++) {
			peer.push_back((uint8_t)(seed + i));
		}
		return Rrcp::bytesToHex(peer);
	}

	struct Fixture {
		std::unique_ptr<RrcpTest::TempDir> tmp;
		std::unique_ptr<Rrcp::Spool> spool;
		std::unique_ptr<Rrcp::ShareAuthority> authority;
		std::unique_ptr<Rrcp::SharePolicy> policy;
		std::vector<Rrcp::Envelope> handled;
		std::map<std::string, std::string> lastArgs;
		int64_t now = 1795680000;
		std::unique_ptr<Rrcp::Dispatcher> dispatcher;

		Fixture() {
			SALT.clear();
			(void)Rrcp::hexToBytes(
				"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", SALT
			);
			tmp = std::unique_ptr<RrcpTest::TempDir>(new RrcpTest::TempDir());
			spool = std::unique_ptr<Rrcp::Spool>(
				new Rrcp::Spool(&fs, Rrcp::joinPath(tmp->path(), "spool"))
			);
			authority = std::unique_ptr<Rrcp::ShareAuthority>(
				new Rrcp::ShareAuthority("notes", ownerKey(), ownerHashBytes(), SALT)
			);
			policy = std::unique_ptr<Rrcp::SharePolicy>(
				new Rrcp::SharePolicy(ownerHashBytes(), SALT, ownerPubBytes())
			);
			std::map<std::string, Rrcp::Handler> handlers;
			handlers["sync-delta"] = [this](
				const Rrcp::Envelope& envelope,
				const std::map<std::string, std::string>& args,
				const Rrcp::HandlerContext&
			) {
				handled.push_back(envelope);
				lastArgs = args;
			};
			dispatcher = std::unique_ptr<Rrcp::Dispatcher>(
				new Rrcp::Dispatcher(spool.get(), policy.get(), handlers)
			);
		}

		Rrcp::PosixFs fs;

		Rrcp::Envelope makeEnvelope(
			const std::map<std::string, std::string>& overrides = {},
			const Rrcp::Bytes& payload = RrcpTest::bytesOf("delta-bytes")
		) {
			std::map<std::string, std::string> fields;
			fields["v"] = "1";
			fields["id"] = "019a4f12";
			fields["grade"] = "G";
			fields["src"] = peerHex();
			fields["dst"] = "8f3a1c9b2e4d7011aabbccddeeff0011";
			fields["created"] = "1795679520";
			fields["ttl"] = "3628800";
			fields["cmd"] = "sync-delta";
			fields["args"] = "share=notes";
			fields["cap"] = authority->mint(Rrcp::RELATION_WRITE, RrcpTest::peerBytes());
			for (const auto& entry : overrides) {
				fields[entry.first] = entry.second;
			}
			return Rrcp::Envelope(fields, payload);
		}

		Rrcp::Envelope receive(const Rrcp::Envelope& envelope) {
			return spool->receive(envelope.serialize());
		}

		std::vector<Rrcp::Receipt> dispatch(
			const std::string& bearer = "-",
			const Rrcp::Bytes& senderHash = RrcpTest::peerBytes()
		) {
			return dispatcher->processRx(bearer, now, senderHash);
		}

		std::string xferlog() {
			Rrcp::Bytes data = fs.readFile(
				Rrcp::joinPath(Rrcp::joinPath(spool->root(), "state"), "xferlog")
			);
			return std::string(data.begin(), data.end());
		}
	};

	Fixture* fixture = nullptr;

}

void setUp(void) {
	fixture = new Fixture();
}

void tearDown(void) {
	delete fixture;
	fixture = nullptr;
}

void test_delivered_runs_handler_and_commits(void) {
	Rrcp::Envelope envelope = fixture->makeEnvelope();
	fixture->receive(envelope);
	std::vector<Rrcp::Receipt> receipts = fixture->dispatch();
	TEST_ASSERT_EQUAL_STRING("delivered", receipts[0].status.c_str());
	TEST_ASSERT_EQUAL_INT(1, fixture->handled.size());
	TEST_ASSERT_EQUAL_STRING("notes", fixture->lastArgs.at("share").c_str());
	// replay marker committed: full-envelope digest form
	Rrcp::Bytes wire = envelope.serialize();
	TEST_ASSERT_TRUE(fixture->spool->hasSeen(Rrcp::bytesToHex(Rrcp::sha256(wire))));
	TEST_ASSERT_EQUAL_INT(0, fixture->spool->jobs("rx").size());
}

void test_duplicate_replayed_job_dropped(void) {
	// a byte-identical retransmission (same id, same created) is a
	// replay: the full-envelope marker matches and the job is dropped
	Rrcp::Bytes wire = fixture->makeEnvelope().serialize();
	fixture->spool->receive(wire);
	fixture->dispatch();
	fixture->spool->receive(wire);
	std::vector<Rrcp::Receipt> receipts = fixture->dispatch();
	TEST_ASSERT_EQUAL_STRING("duplicate", receipts[0].status.c_str());
	TEST_ASSERT_EQUAL_INT(1, fixture->handled.size());
	TEST_ASSERT_EQUAL_INT(0, fixture->spool->jobs("rx").size());
}

void test_new_job_with_identical_payload_is_reprocessed(void) {
	// a genuinely new transmission (fresh id) carrying an identical
	// payload is processed again — handlers are idempotent, and this is
	// what keeps periodic sync-manifests re-evaluating
	std::string cap = fixture->authority->mint(Rrcp::RELATION_WRITE, RrcpTest::peerBytes());
	fixture->receive(fixture->makeEnvelope({ { "cap", cap } }));
	fixture->dispatch();
	fixture->receive(fixture->makeEnvelope({ { "id", "019a4f13" }, { "cap", cap } }));
	std::vector<Rrcp::Receipt> receipts = fixture->dispatch();
	TEST_ASSERT_EQUAL_STRING("delivered", receipts[0].status.c_str());
	TEST_ASSERT_EQUAL_INT(2, fixture->handled.size());
}

void test_expired_job_deleted(void) {
	fixture->receive(fixture->makeEnvelope({
		{ "created", "1795000000" },
		{ "ttl", "10" },
		{ "flags", "report-del" },
	}));
	std::vector<Rrcp::Receipt> receipts = fixture->dispatch();
	TEST_ASSERT_EQUAL_STRING("expired", receipts[0].status.c_str());
	TEST_ASSERT_TRUE(receipts[0].reportDeletion);
	TEST_ASSERT_EQUAL_INT(0, fixture->handled.size());
	TEST_ASSERT_EQUAL_INT(0, fixture->spool->jobs("rx").size());
}

void test_garbage_cap_rejected_as_cap_denied(void) {
	// a spec-compliant carrier never delivers a cap-less envelope (§3.1
	// requires cap), but a lenient sneakernet drop can: it parses, the
	// token does not
	fixture->receive(fixture->makeEnvelope({ { "cap", "aGVsbG8=" } }));
	std::vector<Rrcp::Receipt> receipts = fixture->dispatch();
	TEST_ASSERT_EQUAL_STRING("rejected", receipts[0].status.c_str());
	TEST_ASSERT_EQUAL_STRING("cap-denied", receipts[0].reason.c_str());
	TEST_ASSERT_EQUAL_INT(0, fixture->handled.size());
}

void test_malformed_envelope_removed_and_reported(void) {
	// junk dropped straight into rx/ (sneakernet §4.3) is consumed
	fixture->fs.writeFile(
		Rrcp::joinPath(Rrcp::joinPath(fixture->spool->root(), "rx"), "garbage-00000000.rrcp"),
		RrcpTest::bytesOf("not an envelope at all\n\n")
	);
	std::vector<Rrcp::Receipt> receipts = fixture->dispatch();
	TEST_ASSERT_EQUAL_STRING("rejected", receipts[0].status.c_str());
	TEST_ASSERT_EQUAL_STRING("malformed-envelope", receipts[0].reason.c_str());
	TEST_ASSERT_EQUAL_INT(0, fixture->fs.listDir(
		Rrcp::joinPath(fixture->spool->root(), "rx")).size());
	TEST_ASSERT_NOT_NULL(std::strstr(fixture->xferlog().c_str(), "rejected:malformed-envelope"));
}

void test_ungranted_peer_rejected_as_cap_denied(void) {
	// the token grants a different peer than the envelope's src claims
	std::string stranger = peerHex(9);
	fixture->receive(fixture->makeEnvelope({
		{ "cap", fixture->authority->mint(Rrcp::RELATION_WRITE, RrcpTest::hexBytes(stranger)) }
	}));
	std::vector<Rrcp::Receipt> receipts = fixture->dispatch();
	TEST_ASSERT_EQUAL_STRING("cap-denied", receipts[0].reason.c_str());
}

void test_unattested_link_sender_rejected(void) {
	// over a link-based bearer the sender must be attested by the
	// convergence layer; a job whose src merely claims an authorized
	// identity must never authorize (caps are bearer tokens)
	Rrcp::Envelope envelope = fixture->makeEnvelope();
	fixture->receive(envelope);
	std::vector<Rrcp::Receipt> receipts = fixture->dispatch("tcp", {});
	TEST_ASSERT_EQUAL_STRING("rejected", receipts[0].status.c_str());
	TEST_ASSERT_EQUAL_STRING("unauthenticated-sender", receipts[0].reason.c_str());
	TEST_ASSERT_EQUAL_INT(0, fixture->handled.size());
	// failed jobs are not committed: retry after proper attestation works
	Rrcp::Bytes wire = envelope.serialize();
	TEST_ASSERT_FALSE(
		fixture->spool->hasSeen(Rrcp::bytesToHex(Rrcp::sha256(wire)))
	);
}

void test_sneakernet_falls_back_to_src(void) {
	// physical-media bearers vouch for delivery integrity, so the
	// envelope's src is an acceptable authorization identity there
	Rrcp::Envelope envelope = fixture->makeEnvelope();
	fixture->receive(envelope);
	std::vector<Rrcp::Receipt> receipts = fixture->dispatch("sneakernet", {});
	TEST_ASSERT_EQUAL_STRING("delivered", receipts[0].status.c_str());
	TEST_ASSERT_EQUAL_INT(1, fixture->handled.size());
	Rrcp::Bytes wire = envelope.serialize();
	TEST_ASSERT_TRUE(fixture->spool->hasSeen(Rrcp::bytesToHex(Rrcp::sha256(wire))));
}

void test_read_relation_not_valid_for_write_command(void) {
	fixture->receive(fixture->makeEnvelope({
		{ "cap", fixture->authority->mint("read", RrcpTest::peerBytes()) },
	}));
	std::vector<Rrcp::Receipt> receipts = fixture->dispatch();
	TEST_ASSERT_EQUAL_STRING("cap-denied", receipts[0].reason.c_str());
}

void test_unknown_command_rejected(void) {
	// a command name outside the token charset is malformed outright
	fixture->receive(fixture->makeEnvelope({ { "cmd", "rmdir" }, { "args", "" } }));
	std::vector<Rrcp::Receipt> receipts = fixture->dispatch();
	TEST_ASSERT_EQUAL_STRING("rejected", receipts[0].status.c_str());
	TEST_ASSERT_EQUAL_STRING("unknown-cmd", receipts[0].reason.c_str());
}


void test_lxm_handler_merges_verified_delta(void) {
	// §9 pipeline: the sealed paper payload rides the envelope, the
	// dispatcher authorizes the rrcp:cmd:lxm execute grant, the handler
	// unseals with the node identity, and the delta merges into policy
	RNS::Identity receiver(true);
	Rrcp::Bytes receiverPrv;
	Rrcp::hexToBytes(
		"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
		"2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40",
		receiverPrv
	);
	TEST_ASSERT_TRUE(receiver.load_private_key(Rrcp::toRns(receiverPrv)));
	RNS::Identity paperSender(true);
	Rrcp::Bytes senderPrv;
	Rrcp::hexToBytes(
		"4142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60"
		"6162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f80",
		senderPrv
	);
	TEST_ASSERT_TRUE(paperSender.load_private_key(Rrcp::toRns(senderPrv)));

	fixture->dispatcher->handlers()["lxm"] = Rrcp::buildLxmHandler(
		fixture->policy.get(), receiver
	);
	Rrcp::Bytes grantee = RrcpTest::peerBytes();
	Rrcp::Bytes payload = Rrcp::sealPolicyPayload(
		receiver,
		paperSender,
		{ fixture->authority->mint(Rrcp::RELATION_WRITE, grantee) },
		1795679520.0
	);
	Rrcp::Bytes senderHash = Rrcp::fromRns(paperSender.hash());
	fixture->receive(fixture->makeEnvelope(
		{
			{ "cmd", "lxm" },
			{ "args", "" },
			{ "cap", fixture->authority->mintCommand("lxm", senderHash) },
			{ "src", Rrcp::bytesToHex(senderHash) },
		},
		payload
	));
	std::vector<Rrcp::Receipt> receipts = fixture->dispatch("sneakernet", senderHash);
	TEST_ASSERT_EQUAL_STRING("delivered", receipts[0].status.c_str());
	TEST_ASSERT_TRUE(fixture->policy->engine()->evaluate(
		Rrcp::shareObject("notes"), Rrcp::RELATION_WRITE, Rrcp::toRns(grantee)
	));
	// §5 receipt, §9.1: the unsealed paper surfaces on the receipt so
	// hosts whose policy store lives above the dispatcher can apply the
	// same verified operations themselves
	TEST_ASSERT_EQUAL_STRING(Rrcp::TITLE_DACAR_DELTA, receipts[0].paperTitle.c_str());
	TEST_ASSERT_EQUAL_HEX8_ARRAY(
		senderHash.data(), receipts[0].paperSource.data(), senderHash.size()
	);
	TEST_ASSERT_TRUE(receipts[0].paperContent.size() > 0);
	// the plaintext content IS the delta operation payload
	Dacar::Operation decoded = Dacar::Operation::from_payload(Rrcp::toRns(receipts[0].paperContent));
	TEST_ASSERT_EQUAL(Dacar::Action::GRANT, decoded.action());
}

void test_lxm_revocation_after_grant_wins(void) {
	RNS::Identity receiver(true);
	Rrcp::Bytes receiverPrv;
	Rrcp::hexToBytes(
		"0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
		"2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40",
		receiverPrv
	);
	TEST_ASSERT_TRUE(receiver.load_private_key(Rrcp::toRns(receiverPrv)));
	RNS::Identity paperSender(true);
	Rrcp::Bytes senderPrv;
	Rrcp::hexToBytes(
		"4142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f60"
		"6162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f80",
		senderPrv
	);
	TEST_ASSERT_TRUE(paperSender.load_private_key(Rrcp::toRns(senderPrv)));

	fixture->dispatcher->handlers()["lxm"] = Rrcp::buildLxmHandler(
		fixture->policy.get(), receiver
	);
	Rrcp::Bytes grantee = RrcpTest::peerBytes();
	Rrcp::Bytes senderHash = Rrcp::fromRns(paperSender.hash());
	fixture->receive(fixture->makeEnvelope(
		{
			{ "cmd", "lxm" },
			{ "args", "" },
			{ "cap", fixture->authority->mintCommand("lxm", senderHash) },
			{ "src", Rrcp::bytesToHex(senderHash) },
		},
		Rrcp::sealPolicyPayload(
			receiver,
			paperSender,
			{ fixture->authority->mint(Rrcp::RELATION_WRITE, grantee) },
			1795679520.0
		)
	));
	fixture->dispatch("sneakernet", senderHash);
	// the revocation rides grade 0 and flips the LWW state
	fixture->receive(fixture->makeEnvelope(
		{
			{ "cmd", "lxm" },
			{ "args", "" },
			{ "cap", fixture->authority->mintCommand("lxm", senderHash) },
			{ "src", Rrcp::bytesToHex(senderHash) },
			{ "grade", "0" },
		},
		Rrcp::sealPolicyPayload(
			receiver,
			paperSender,
			{ fixture->authority->revoke(Rrcp::RELATION_WRITE, grantee) },
			1795679530.0
		)
	));
	std::vector<Rrcp::Receipt> receipts = fixture->dispatch("sneakernet", senderHash);
	TEST_ASSERT_EQUAL_STRING("delivered", receipts[0].status.c_str());
	TEST_ASSERT_FALSE(fixture->policy->engine()->evaluate(
		Rrcp::shareObject("notes"), Rrcp::RELATION_WRITE, Rrcp::toRns(grantee)
	));
}

void test_lxm_command_rejected_fail_closed(void) {
	// SPEC.md §9: cmd=lxm is only allowlisted when the node wires
	// buildLxmHandler — an allowlist without it fails closed with
	// unknown-cmd rather than accepting an unverifiable payload
	fixture->receive(fixture->makeEnvelope({ { "cmd", "lxm" }, { "args", "" } }));
	std::vector<Rrcp::Receipt> receipts = fixture->dispatch();
	TEST_ASSERT_EQUAL_STRING("rejected", receipts[0].status.c_str());
	TEST_ASSERT_EQUAL_STRING("unknown-cmd", receipts[0].reason.c_str());
}

void test_share_scoped_command_without_share_rejected(void) {
	fixture->receive(fixture->makeEnvelope({ { "args", "" } }));
	std::vector<Rrcp::Receipt> receipts = fixture->dispatch();
	TEST_ASSERT_EQUAL_STRING("malformed-args", receipts[0].reason.c_str());
}

void test_malformed_args_rejected(void) {
	fixture->receive(fixture->makeEnvelope({ { "args", "share=notes broken" } }));
	std::vector<Rrcp::Receipt> receipts = fixture->dispatch();
	TEST_ASSERT_EQUAL_STRING("malformed-args", receipts[0].reason.c_str());
}

void test_handler_error_contained(void) {
	fixture->dispatcher->handlers()["sync-delta"] =
		[](const Rrcp::Envelope&, const std::map<std::string, std::string>&,
		   const Rrcp::HandlerContext&) {
			throw std::runtime_error("boom");
		};
	fixture->receive(fixture->makeEnvelope());
	std::vector<Rrcp::Receipt> receipts = fixture->dispatch();
	TEST_ASSERT_EQUAL_STRING("handler-error", receipts[0].reason.c_str());
	// failed jobs are not committed as seen: retry is possible
	TEST_ASSERT_EQUAL_INT(0, fixture->spool->jobs("rx").size());
	Rrcp::Bytes payload = RrcpTest::bytesOf("delta-bytes");
	TEST_ASSERT_FALSE(
		fixture->spool->hasSeen(Rrcp::bytesToHex(Rrcp::sha256(payload)))
	);
}

void test_non_share_command_skips_authorization(void) {
	int calls = 0;
	fixture->dispatcher->handlers()["rrcp-ccs"] =
		[&calls](const Rrcp::Envelope&, const std::map<std::string, std::string>&,
		         const Rrcp::HandlerContext&) {
			calls++;
		};
	// envelope must carry a syntactically present cap (§3.1 requires it)
	// but non-share commands never decode or evaluate it
	fixture->receive(fixture->makeEnvelope({ { "cmd", "rrcp-ccs" }, { "args", "" }, { "cap", "aGVsbG8=" } }));
	std::vector<Rrcp::Receipt> receipts = fixture->dispatch();
	TEST_ASSERT_EQUAL_STRING("delivered", receipts[0].status.c_str());
	TEST_ASSERT_EQUAL_INT(1, calls);
}

void test_xferlog_accounting_line(void) {
	fixture->receive(fixture->makeEnvelope());
	fixture->dispatch();
	std::string log = fixture->xferlog();
	// trim trailing newline
	TEST_ASSERT_TRUE(!log.empty() && log.back() == '\n');
	log.pop_back();
	std::vector<std::string> fields;
	size_t start = 0;
	while (start <= log.size()) {
		size_t end = log.find(' ', start);
		if (end == std::string::npos) {
			end = log.size();
		}
		fields.push_back(log.substr(start, end - start));
		start = end + 1;
		if (end == log.size()) {
			break;
		}
	}
	TEST_ASSERT_EQUAL_INT(8, fields.size());
	TEST_ASSERT_EQUAL_STRING("1795680000", fields[0].c_str());
	TEST_ASSERT_EQUAL_STRING(peerHex().c_str(), fields[1].c_str());
	TEST_ASSERT_TRUE(std::atol(fields[2].c_str()) > 0);
	TEST_ASSERT_EQUAL_STRING("-", fields[4].c_str());
	TEST_ASSERT_EQUAL_STRING("G", fields[5].c_str());
	TEST_ASSERT_EQUAL_STRING("sync-delta", fields[6].c_str());
	TEST_ASSERT_EQUAL_STRING("delivered", fields[7].c_str());
}

void test_rejected_jobs_log_reason_in_status(void) {
	fixture->receive(fixture->makeEnvelope({ { "cap", "aGVsbG8=" } }));
	fixture->dispatch();
	std::string log = fixture->xferlog();
	TEST_ASSERT_TRUE(log.size() > 20);
	std::string trimmed = log;
	while (!trimmed.empty() && (trimmed.back() == '\n' || trimmed.back() == ' ')) {
		trimmed.pop_back();
	}
	const std::string tail = "rejected:cap-denied";
	TEST_ASSERT_TRUE(
		trimmed.size() >= tail.size() &&
		trimmed.compare(trimmed.size() - tail.size(), tail.size(), tail) == 0
	);
}

void test_oversized_rx_file_consumed_without_reading(void) {
	// files can land in rx/ past the ingest bound only via a lenient
	// sneakernet drop; they are consumed un-read rather than loaded
	Rrcp::Bytes big(16 * 1024 * 1024 + 1, 'x');
	fixture->fs.writeFile(
		Rrcp::joinPath(Rrcp::joinPath(fixture->spool->root(), "rx"), "big-00000000.rrcp"),
		big
	);
	std::vector<Rrcp::Receipt> receipts = fixture->dispatch();
	TEST_ASSERT_EQUAL_STRING("rejected", receipts[0].status.c_str());
	TEST_ASSERT_EQUAL_STRING("oversized-envelope", receipts[0].reason.c_str());
	TEST_ASSERT_EQUAL_INT(0, fixture->spool->jobs("rx").size());
}

void test_bearer_recorded(void) {
	fixture->receive(fixture->makeEnvelope());
	fixture->dispatch("tcp");
	TEST_ASSERT_NOT_NULL(std::strstr(fixture->xferlog().c_str(), " tcp "));
}

void test_parse_args(void) {
	std::map<std::string, std::string> args = Rrcp::parseArgs("share=notes base_seq=41");
	TEST_ASSERT_EQUAL_STRING("notes", args.at("share").c_str());
	TEST_ASSERT_EQUAL_STRING("41", args.at("base_seq").c_str());
	TEST_ASSERT_EQUAL_INT(0, Rrcp::parseArgs("").size());
	TEST_ASSERT_THROW_RRCP(Rrcp::parseArgs("nobreak"));
	TEST_ASSERT_THROW_RRCP(Rrcp::parseArgs("a=1 a=2"));
}

int main(void) {
	UNITY_BEGIN();
	RUN_TEST(test_delivered_runs_handler_and_commits);
	RUN_TEST(test_duplicate_replayed_job_dropped);
	RUN_TEST(test_new_job_with_identical_payload_is_reprocessed);
	RUN_TEST(test_expired_job_deleted);
	RUN_TEST(test_garbage_cap_rejected_as_cap_denied);
	RUN_TEST(test_malformed_envelope_removed_and_reported);
	RUN_TEST(test_ungranted_peer_rejected_as_cap_denied);
	RUN_TEST(test_unattested_link_sender_rejected);
	RUN_TEST(test_sneakernet_falls_back_to_src);
	RUN_TEST(test_read_relation_not_valid_for_write_command);
	RUN_TEST(test_unknown_command_rejected);
	RUN_TEST(test_lxm_command_rejected_fail_closed);
	RUN_TEST(test_lxm_handler_merges_verified_delta);
	RUN_TEST(test_lxm_revocation_after_grant_wins);
	RUN_TEST(test_share_scoped_command_without_share_rejected);
	RUN_TEST(test_malformed_args_rejected);
	RUN_TEST(test_handler_error_contained);
	RUN_TEST(test_non_share_command_skips_authorization);
	RUN_TEST(test_xferlog_accounting_line);
	RUN_TEST(test_rejected_jobs_log_reason_in_status);
	RUN_TEST(test_oversized_rx_file_consumed_without_reading);
	RUN_TEST(test_bearer_recorded);
	RUN_TEST(test_parse_args);
	return UNITY_END();
}
