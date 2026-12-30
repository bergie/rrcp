/*
 * RRCP C++ port — multi-share Node wiring (§5, §6.2). The Node mounts
 * several shares over one identity, one transport destination, and one
 * spool: the §6.2 handlers route each job to the share named in its args
 * and reject unmounted ones, each share keeps its own §6.1 index state
 * and cap authority, and the daemon loop dials and scans per share.
 *
 * One Reticulum per process (RNS transport state is process-global) and
 * one pumped Node: the mint-mode stack is built once in main(); the
 * provision-mode stack shares the same Reticulum and is never pumped, so
 * no RNS callback ever fires on its Transport. Constructors that fail
 * validation throw before the Transport exists, so they clobber nothing.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "unity.h"

#include <cstdio>

#include <cstdlib>

#include <cstring>

#include <map>

#include <memory>

#include <string>

#include <unistd.h>

#include "Rrcp.h"

#include "Rrcp/Node.h"

#include "TestUtil.h"

#include <Dacar/Operation.h>

#include <microReticulum/Reticulum.h>
#include <microReticulum/Utilities/OS.h>

#include <microStore/Adapters/UniversalFileSystem.h>

#include "TestStampPolicy.h"
#include "UdpPointInterface.h"

namespace {

	const int64_t NOW = 1795680000;
	const uint32_t T0 = 1795679000;  // file mtime, before NOW

	Rrcp::Bytes salt() {
		Rrcp::Bytes out;
		(void)Rrcp::hexToBytes(
			"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", out
		);
		return out;
	}

	Rrcp::Bytes ownerKey() {
		Rrcp::Bytes out;
		(void)Rrcp::hexToBytes(
			"e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff0001020304050607", out
		);
		return out;
	}

	Rrcp::Bytes ownerHash() {
		Rrcp::Bytes out;
		(void)Rrcp::hexToBytes("abd754a99553f44dd1d8c5dff43b00a4", out);
		return out;
	}

	// The full 64-byte RNS public key of the deterministic fixture owner —
	// the same material the dispatcher and transport suites pin.
	Rrcp::Bytes ownerFullPub() {
		Rrcp::Bytes out;
		(void)Rrcp::hexToBytes(
			"4d5bab89b0733d9d8dcecf04f321c90b761b7765a6bdb2bddbfad3e7abdf1f66"
			"de8f149f39bde3c99971dc6141dda6afc1a185de14af7c52f702ff5aaaf51ae8", out
		);
		return out;
	}

	uint64_t hlcNow() {
		return Dacar::pack(uint64_t(NOW) * 1000ULL, 0);
	}

	// A synthetic 16-byte sender identity hash (the cap grantee).
	Rrcp::Bytes senderHash(int seed) {
		Rrcp::Bytes out;
		for (int i = 0; i < 16; i++) {
			out.push_back((uint8_t)(seed * 16 + i));
		}
		return out;
	}

	std::string peerHex(int seed) {
		Rrcp::Bytes peer;
		for (int i = 0; i < 16; i++) {
			peer.push_back((uint8_t)(seed + i));
		}
		return Rrcp::bytesToHex(peer);
	}

	Rrcp::Bytes body(const char* text) {
		return Rrcp::Bytes(text, text + std::strlen(text));
	}

	// One RNS stack plus scratch space. Tests build Nodes onto it with
	// build(); share roots must be filled from tmp->path() before building.
	// Each successfully built Node registers its own transport destination,
	// so a second Node needs a second identity — same hash would collide.
	struct Stack {
		microStore::Adapters::UniversalFileSystem rnsFs;
		RNS::Reticulum reticulum;
		RNS::Identity identity;
		RNS::Identity provisionIdentity;
		Rrcp::PosixFs fs;
		std::unique_ptr<RrcpTest::TempDir> tmp;
		std::unique_ptr<Rrcp::Node> node;

		Stack(int port) : reticulum(), identity(true), provisionIdentity(true) {
			RNS::Utilities::OS::register_filesystem(rnsFs);

			// A UDP interface in a port range disjoint from the transport
			// suite, so parallel ctest runs never collide; no traffic flows.
			UdpPointInterface* udp = new UdpPointInterface(
				"node-test-udp", port, "127.0.0.1", port + 1
			);
			TEST_ASSERT_TRUE_MESSAGE(udp->start(), "failed to bind UDP port");
			RNS::Interface udp_handle(udp);
			RNS::Transport::register_interface(udp_handle);

			reticulum.transport_enabled(true);
			reticulum.start();
			RrcpTest::applyStampPolicy();
			tmp = std::unique_ptr<RrcpTest::TempDir>(new RrcpTest::TempDir());
		}

		std::unique_ptr<Rrcp::Node> build(const Rrcp::NodeOptions& options, RNS::Identity& nodeIdentity) {
			return std::unique_ptr<Rrcp::Node>(
				new Rrcp::Node(nodeIdentity, reticulum, &fs, options)
			);
		}

		std::string shareRoot(const std::string& name) {
			std::string root = Rrcp::joinPath(tmp->path(), "share-" + name);
			fs.mkdirs(root);
			return root;
		}
	};

	std::unique_ptr<Stack> g_stack;

}

void setUp(void) {}

void tearDown(void) {}

namespace {

	Rrcp::NodeOptions mintOptions() {
		Rrcp::NodeOptions options;
		options.spoolRoot = Rrcp::joinPath(g_stack->tmp->path(), "spool");
		options.nodeName = "n1";
		options.now = NOW;
		options.ownerPrivateKey = ownerKey();
		options.ownerPublicKey = ownerFullPub();
		options.salt = salt();
		options.peer = peerHex(0xA0);  // the global peer fallback
		Rrcp::ShareConfig notes;
		notes.name = "notes";
		notes.root = g_stack->shareRoot("notes");
		Rrcp::ShareConfig documents;
		documents.name = "documents";
		documents.root = g_stack->shareRoot("documents");
		documents.peer = peerHex(0xB0);  // the per-share peer override
		documents.maxFileBytes = 1024;
		options.shares = {notes, documents};
		return options;
	}

	Rrcp::NodeOptions baseOptions() {
		Rrcp::NodeOptions options;
		options.spoolRoot = Rrcp::joinPath(g_stack->tmp->path(), "spool-x");
		options.nodeName = "nx";
		options.now = NOW;
		options.ownerPrivateKey = ownerKey();
		options.ownerPublicKey = ownerFullPub();
		options.salt = salt();
		Rrcp::ShareConfig one;
		one.name = "s1";
		one.root = g_stack->shareRoot("s1");
		options.shares = {one};
		return options;
	}

	// One user job claiming *share*, carrying an explicit cap.
	Rrcp::Envelope jobWithCap(
		const std::string& cmd,
		const std::string& share,
		const Rrcp::Bytes& sender,
		const std::string& cap,
		const Rrcp::Bytes& payload
	) {
		std::map<std::string, std::string> fields;
		fields["v"] = "1";
		fields["id"] = Rrcp::randomJobId();
		fields["grade"] = "A";
		fields["src"] = Rrcp::bytesToHex(sender);
		fields["dst"] = g_stack->node->destinationHash();
		fields["created"] = std::to_string(NOW);
		fields["ttl"] = "3600";
		fields["cmd"] = cmd;
		fields["args"] = "share=" + share;
		fields["cap"] = cap;
		return Rrcp::Envelope(fields, payload);
	}

	Rrcp::Envelope job(
		const std::string& cmd,
		const std::string& share,
		const Rrcp::Bytes& sender,
		const Rrcp::Bytes& payload
	) {
		return jobWithCap(cmd, share, sender,
			g_stack->node->mount(share)->authority->mint("write", sender, hlcNow()),
			payload
		);
	}

	void assertDelivered(const std::vector<Rrcp::Receipt>& receipts) {
		TEST_ASSERT_EQUAL(1, receipts.size());
		TEST_ASSERT_EQUAL_STRING("delivered", receipts[0].status.c_str());
	}

	void assertRejected(const std::vector<Rrcp::Receipt>& receipts, const char* reason) {
		TEST_ASSERT_EQUAL(1, receipts.size());
		TEST_ASSERT_EQUAL_STRING("rejected", receipts[0].status.c_str());
		TEST_ASSERT_EQUAL_STRING(reason, receipts[0].reason.c_str());
	}

	// ------------------------------------------------------------------
	// resolveShareCaps (pure)
	// ------------------------------------------------------------------

	void test_share_labeled_global_tokens_apply_to_their_share(void) {
		std::map<std::string, std::string> merged = Rrcp::resolveShareCaps(
			{"notes/write=T1", "execute=T2"}, {}, "notes"
		);
		TEST_ASSERT_EQUAL(2, merged.size());
		TEST_ASSERT_EQUAL_STRING("T1", merged.at("write").c_str());
		TEST_ASSERT_EQUAL_STRING("T2", merged.at("execute").c_str());
	}

	void test_share_labeled_global_tokens_skip_other_shares(void) {
		std::map<std::string, std::string> merged = Rrcp::resolveShareCaps(
			{"notes/write=T1", "execute=T2"}, {}, "documents"
		);
		TEST_ASSERT_EQUAL(1, merged.size());
		TEST_ASSERT_EQUAL_STRING("T2", merged.at("execute").c_str());
	}

	void test_per_share_tokens_override_global_per_relation(void) {
		std::map<std::string, std::string> merged = Rrcp::resolveShareCaps(
			{"notes/write=T1", "execute=T2"}, {"write=T3"}, "documents"
		);
		TEST_ASSERT_EQUAL(2, merged.size());
		TEST_ASSERT_EQUAL_STRING("T3", merged.at("write").c_str());
		TEST_ASSERT_EQUAL_STRING("T2", merged.at("execute").c_str());
	}

	void test_per_share_token_labeled_for_another_share_rejected(void) {
		TEST_ASSERT_THROW_RRCP(Rrcp::resolveShareCaps({}, {"documents/read=T4"}, "notes"));
	}

	void test_unknown_relation_rejected(void) {
		TEST_ASSERT_THROW_RRCP(Rrcp::resolveShareCaps({}, {"admin=T5"}, "notes"));
	}

	// ------------------------------------------------------------------
	// Constructor validation (all throw before the Transport exists)
	// ------------------------------------------------------------------

	void test_rejects_empty_share_set(void) {
		Rrcp::NodeOptions options = baseOptions();
		options.shares.clear();
		TEST_ASSERT_THROW_RRCP(g_stack->build(options, g_stack->identity));
	}

	void test_rejects_duplicate_share_names(void) {
		Rrcp::NodeOptions options = baseOptions();
		Rrcp::ShareConfig second = options.shares.front();
		second.root = g_stack->shareRoot("s2");
		options.shares.push_back(second);
		TEST_ASSERT_THROW_RRCP(g_stack->build(options, g_stack->identity));
	}

	void test_rejects_malformed_share_names(void) {
		Rrcp::NodeOptions options = baseOptions();
		options.shares.front().name = "bad name";
		TEST_ASSERT_THROW_RRCP(g_stack->build(options, g_stack->identity));
	}

	void test_rejects_missing_root(void) {
		Rrcp::NodeOptions options = baseOptions();
		options.shares.front().root.clear();
		TEST_ASSERT_THROW_RRCP(g_stack->build(options, g_stack->identity));
	}

	void test_rejects_malformed_per_share_peer(void) {
		Rrcp::NodeOptions options = baseOptions();
		options.shares.front().peer = "nothex";
		TEST_ASSERT_THROW_RRCP(g_stack->build(options, g_stack->identity));
	}

	void test_rejects_malformed_global_peer(void) {
		Rrcp::NodeOptions options = baseOptions();
		options.peer = "xyz";
		TEST_ASSERT_THROW_RRCP(g_stack->build(options, g_stack->identity));
	}

	void test_rejects_unlabeled_caps_with_several_shares(void) {
		Rrcp::NodeOptions options = baseOptions();
		options.ownerPrivateKey.clear();  // provision mode: the rule applies
		Rrcp::ShareConfig second;
		second.name = "s2";
		second.root = g_stack->shareRoot("s2");
		options.shares.push_back(second);
		options.caps = {"execute=T2"};
		TEST_ASSERT_THROW_RRCP(g_stack->build(options, g_stack->identity));
	}

	// ------------------------------------------------------------------
	// Node wiring (mint mode, one pumped stack for the whole suite)
	// ------------------------------------------------------------------

	void test_mounts_every_share(void) {
		TEST_ASSERT_EQUAL(2, g_stack->node->mounts().size());
		const Rrcp::ShareMount* notes = g_stack->node->mount("notes");
		const Rrcp::ShareMount* documents = g_stack->node->mount("documents");
		TEST_ASSERT_NOT_NULL(notes);
		TEST_ASSERT_NOT_NULL(documents);
		TEST_ASSERT_EQUAL_STRING("notes", notes->share().c_str());
		TEST_ASSERT_EQUAL_STRING(
			Rrcp::joinPath(g_stack->tmp->path(), "share-notes").c_str(),
			notes->engine->root().c_str()
		);
		TEST_ASSERT_EQUAL_STRING(peerHex(0xA0).c_str(), notes->peer.c_str());
		TEST_ASSERT_EQUAL_STRING(peerHex(0xB0).c_str(), documents->peer.c_str());
		TEST_ASSERT_EQUAL(1024, documents->engine->index().max_file_bytes);
		TEST_ASSERT_EQUAL(65536, notes->engine->index().max_file_bytes);
		TEST_ASSERT_NULL(g_stack->node->mount("ghost"));
	}

	void test_dispatch_routes_to_the_claimed_share_only(void) {
		Rrcp::Bytes sender = senderHash(1);
		Rrcp::DeltaWriter writer;
		writer.addFile("note-a.txt", body("note"), T0, {{"peer1", 1}});
		Rrcp::Envelope envelope = job("sync-delta", "notes", sender, writer.bytes());
		g_stack->node->spool().receive(envelope.serialize());
		std::vector<Rrcp::Receipt> receipts =
			g_stack->node->dispatcher().processRx("-", NOW, sender, Rrcp::Bytes());
		assertDelivered(receipts);
		// the delta landed in the claimed share's engine only
		TEST_ASSERT_TRUE(g_stack->node->mount("notes")->engine->index().entries.count("note-a.txt"));
		TEST_ASSERT_FALSE(g_stack->node->mount("documents")->engine->index().entries.count("note-a.txt"));
		// each share persists its own §6.1 index under the shared state/
		TEST_ASSERT_TRUE(g_stack->fs.isFile(Rrcp::joinPath(
			Rrcp::joinPath(Rrcp::joinPath(g_stack->tmp->path(), "spool"), "state"),
			"sync-notes.ndb"
		)));
	}

	void test_dispatch_rejects_a_foreign_share_claim(void) {
		Rrcp::Bytes sender = senderHash(2);
		// a valid notes write cap, claiming the documents object: the §5
		// authorization evaluates against the claimed rrcp:sync:<share>
		std::string cap =
			g_stack->node->mount("notes")->authority->mint("write", sender, hlcNow());
		Rrcp::Envelope envelope =
			jobWithCap("sync-delta", "documents", sender, cap, body("x"));
		g_stack->node->spool().receive(envelope.serialize());
		std::vector<Rrcp::Receipt> receipts =
			g_stack->node->dispatcher().processRx("-", NOW, sender, Rrcp::Bytes());
		assertRejected(receipts, "cap-denied");
		// the documents engine saw nothing
		TEST_ASSERT_TRUE(g_stack->node->mount("documents")->engine->index().entries.empty());
	}

	void test_dispatch_rejects_an_unmounted_share(void) {
		Rrcp::Bytes sender = senderHash(3);
		// a valid cap on an object this node does not mount: the §6
		// named-share dispatch rejects before any engine runs
		Rrcp::ShareAuthority ghost("ghost", ownerKey(), ownerHash(), salt());
		Rrcp::Envelope envelope = jobWithCap(
			"sync-delta", "ghost", sender, ghost.mint("write", sender, hlcNow()), body("x")
		);
		g_stack->node->spool().receive(envelope.serialize());
		std::vector<Rrcp::Receipt> receipts =
			g_stack->node->dispatcher().processRx("-", NOW, sender, Rrcp::Bytes());
		assertRejected(receipts, "handler-error");
	}

	void test_provision_mode_merges_caps_per_share(void) {
		// provisioned caps are verified Dacar grant operations, not opaque
		// strings: mint real grants for the provision node's identity
		// (distinct HLCs so each token is a distinct operation)
		Rrcp::Bytes self = Rrcp::bytesFromRns(g_stack->provisionIdentity.hash());
		Rrcp::ShareAuthority notesAuthority("notes", ownerKey(), ownerHash(), salt());
		Rrcp::ShareAuthority documentsAuthority("documents", ownerKey(), ownerHash(), salt());
		std::string notesWrite = notesAuthority.mint("write", self, hlcNow());
		std::string notesExecute = notesAuthority.mint("execute", self, hlcNow() + 1);
		std::string documentsExecute = notesAuthority.mint("execute", self, hlcNow() + 2);
		std::string documentsWrite = documentsAuthority.mint("write", self, hlcNow() + 3);

		Rrcp::NodeOptions options;
		options.spoolRoot = Rrcp::joinPath(g_stack->tmp->path(), "spool-provision");
		options.nodeName = "n2";
		options.now = NOW;
		options.ownerPublicKey = ownerFullPub();
		options.salt = salt();
		// share-labeled globals (the --cap analogue); unlabeled tokens are
		// a single-share form and rejected for two shares
		options.caps = {"notes/write=" + notesWrite,
			"notes/execute=" + notesExecute,
			"documents/execute=" + documentsExecute};
		Rrcp::ShareConfig notes;
		notes.name = "notes";
		notes.root = g_stack->shareRoot("p-notes");
		Rrcp::ShareConfig documents;
		documents.name = "documents";
		documents.root = g_stack->shareRoot("p-documents");
		documents.caps = {"write=" + documentsWrite};  // per-share override
		options.shares = {notes, documents};
		std::unique_ptr<Rrcp::Node> provision =
			g_stack->build(options, g_stack->provisionIdentity);
		Rrcp::Bytes sender = senderHash(4);
		TEST_ASSERT_EQUAL_STRING(
			notesWrite.c_str(), provision->mount("notes")->authority->mint("write", sender, hlcNow()).c_str()
		);
		TEST_ASSERT_EQUAL_STRING(
			notesExecute.c_str(), provision->mount("notes")->authority->mint("execute", sender, hlcNow()).c_str()
		);
		TEST_ASSERT_EQUAL_STRING(
			documentsWrite.c_str(), provision->mount("documents")->authority->mint("write", sender, hlcNow()).c_str()
		);
		TEST_ASSERT_EQUAL_STRING(
			documentsExecute.c_str(), provision->mount("documents")->authority->mint("execute", sender, hlcNow()).c_str()
		);
		TEST_ASSERT_THROW_RRCP(
			provision->mount("documents")->authority->mint("read", sender, hlcNow())
		);
	}

	void test_provision_mode_accepts_unlabeled_caps_for_a_single_share(void) {
		// a fresh identity: every successfully built Node registers its own
		// transport destination, so a second build needs a second identity
		RNS::Identity fresh(true);
		Rrcp::Bytes self = Rrcp::bytesFromRns(fresh.hash());
		Rrcp::ShareAuthority authority("s1", ownerKey(), ownerHash(), salt());
		std::string write = authority.mint("write", self, hlcNow());
		Rrcp::NodeOptions options = baseOptions();
		options.ownerPrivateKey.clear();  // provision mode
		options.caps = {"write=" + write};
		std::unique_ptr<Rrcp::Node> provision = g_stack->build(options, fresh);
		Rrcp::Bytes sender = senderHash(5);
		TEST_ASSERT_EQUAL_STRING(
			write.c_str(), provision->mount("s1")->authority->mint("write", sender, hlcNow()).c_str()
		);
	}

	void test_runonce_smoke(void) {
		// one cycle: announce (cheap stamp policy), seen prune, a dial
		// attempt at the unlinked peers (fails fast, self-heals), drain,
		// custody retry — then a second within every interval window; no
		// links are up, so no share scan runs and no jobs are enqueued
		g_stack->node->runOnce();
		g_stack->node->runOnce();
	}

	// Destroying a node must deregister its transport destination: micro-
	// Reticulum's Destination destructor deliberately skips deregistration
	// (it may run during transport teardown), so without Rrcp::Transport's
	// destructor the same-identity rebuild below failed with "already
	// registered". The rebuild also exercises a second registration over
	// the same identity on the suite's one RNS stack.
	void test_same_identity_node_rebuild_after_destroy(void) {
		g_stack->node.reset();
		g_stack->node = g_stack->build(mintOptions(), g_stack->identity);
		TEST_ASSERT_NOT_NULL(g_stack->node.get());
		TEST_ASSERT_FALSE(g_stack->node->destinationHash().empty());
		g_stack->node->runOnce();
	}

}

int main(void) {
	// Scratch CWD: microStore's PosixFileSystem is CWD-relative on native.
	char tmpl[] = "/tmp/rrcp-node-test-XXXXXX";
	char* dir = mkdtemp(tmpl);
	if (dir == nullptr) {
		fprintf(stderr, "FAIL: mkdtemp failed\n");
		return 1;
	}
	if (chdir(dir) != 0) {
		return 1;
	}

	// The suite's one RNS stack; the mint-mode Node under test builds on
	// it before any test runs (see the file comment on the single-flight
	// constraint).
	g_stack = std::unique_ptr<Stack>(new Stack(55000 + (getpid() % 2400)));
	g_stack->node = g_stack->build(mintOptions(), g_stack->identity);

	UNITY_BEGIN();
	RUN_TEST(test_share_labeled_global_tokens_apply_to_their_share);
	RUN_TEST(test_share_labeled_global_tokens_skip_other_shares);
	RUN_TEST(test_per_share_tokens_override_global_per_relation);
	RUN_TEST(test_per_share_token_labeled_for_another_share_rejected);
	RUN_TEST(test_unknown_relation_rejected);
	RUN_TEST(test_rejects_empty_share_set);
	RUN_TEST(test_rejects_duplicate_share_names);
	RUN_TEST(test_rejects_malformed_share_names);
	RUN_TEST(test_rejects_missing_root);
	RUN_TEST(test_rejects_malformed_per_share_peer);
	RUN_TEST(test_rejects_malformed_global_peer);
	RUN_TEST(test_rejects_unlabeled_caps_with_several_shares);
	RUN_TEST(test_mounts_every_share);
	RUN_TEST(test_dispatch_routes_to_the_claimed_share_only);
	RUN_TEST(test_dispatch_rejects_a_foreign_share_claim);
	RUN_TEST(test_dispatch_rejects_an_unmounted_share);
	RUN_TEST(test_provision_mode_merges_caps_per_share);
	RUN_TEST(test_provision_mode_accepts_unlabeled_caps_for_a_single_share);
	RUN_TEST(test_runonce_smoke);
	RUN_TEST(test_same_identity_node_rebuild_after_destroy);
	return UNITY_END();
}
