/*
 * RRCP C++ port — two-process §4.1 transport integration over UDP loopback.
 *
 * The canonical flow end to end: the parent process scans a real share
 * directory, enqueues a small sync-manifest job (grade A, link.request
 * path) and a bulk sync-delta job (grade G, RNS Resource path) carrying
 * Dacar caps minted for the parent's link-attested identity, connects to
 * the node's announced destination, and drains the spool. The node runs
 * as a subprocess (RNS transport state is process-global), ingests both
 * jobs, dispatches them through its Dacar policy, and applies the delta
 * to its share.
 *
 * Exit code 0 = both jobs converged (byte parity in the node's share).
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "Rrcp.h"

#include "UdpPointInterface.h"
#include "TestStampPolicy.h"

#include <microReticulum/Reticulum.h>
#include <microReticulum/Utilities/OS.h>

#include <microStore/Adapters/UniversalFileSystem.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <sys/wait.h>
#include <unistd.h>

#include <signal.h>

#ifndef NODE_EXECUTABLE
#define NODE_EXECUTABLE "./rrcp_node"
#endif

static Rrcp::Bytes hexBytes(const std::string& hex) {
	Rrcp::Bytes out;
	if (!Rrcp::hexToBytes(hex, out)) {
		fprintf(stderr, "FAIL: malformed hex argument\n");
		exit(1);
	}
	return out;
}

static RNS::Bytes toRns(const Rrcp::Bytes& data) {
	return RNS::Bytes(data.data(), data.size());
}

static bool waitForReportLine(const std::string& reportFile, const std::string& needle,
	RNS::Reticulum& reticulum, double timeoutSeconds) {
	const double deadline = RNS::Utilities::OS::time() + timeoutSeconds;
	while (RNS::Utilities::OS::time() < deadline) {
		reticulum.loop(); // keep pumping while we wait
		FILE* fh = fopen(reportFile.c_str(), "r");
		if (fh != nullptr) {
			char line[512];
			while (fgets(line, sizeof(line), fh) != nullptr) {
				if (strstr(line, needle.c_str()) != nullptr) {
					fclose(fh);
					return true;
				}
			}
			fclose(fh);
		}
		RNS::Utilities::OS::sleep(0.05);
	}
	return false;
}

int main() {
	// Scratch CWD (microStore's PosixFileSystem is CWD-relative on native).
	char tmpl[] = "/tmp/rrcp-transport-test-XXXXXX";
	char* dir = mkdtemp(tmpl);
	if (!dir) {
		fprintf(stderr, "mkdtemp failed\n");
		return 1;
	}
	if (chdir(dir) != 0) {
		return 1;
	}

	// Point-to-point ports, derived from the PID to avoid collisions.
	const int clientPort = 41000 + (getpid() % 10000);
	const int nodePort = clientPort + 1;
	const std::string base = dir;

	// Shared provisioning: the deterministic fixture owner (the same key
	// material the parity fixtures pin) and namespace salt.
	const std::string ownerKeyHex =
		"e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff0001020304050607";
	const std::string ownerFullPubHex =
		"4d5bab89b0733d9d8dcecf04f321c90b761b7765a6bdb2bddbfad3e7abdf1f66"
		"de8f149f39bde3c99971dc6141dda6afc1a185de14af7c52f702ff5aaaf51ae8";
	const std::string saltHex =
		"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

	const std::string spoolPath = base + "/spool";
	const std::string sharePath = base + "/share";
	const std::string peerFile = base + "/node.peer";
	const std::string reportFile = base + "/node.log";
	const std::string nodeLog = base + "/node.out";

	// -- spawn the node in a second process (second RNS stack) ------------
	pid_t nodePid = fork();
	if (nodePid == 0) {
		freopen(nodeLog.c_str(), "w", stdout);
		freopen(nodeLog.c_str(), "w", stderr);
		execl(NODE_EXECUTABLE, NODE_EXECUTABLE,
			std::to_string(nodePort).c_str(), std::to_string(clientPort).c_str(),
			spoolPath.c_str(), sharePath.c_str(), "nodeb",
			ownerKeyHex.c_str(), ownerFullPubHex.c_str(), saltHex.c_str(),
			peerFile.c_str(), reportFile.c_str(), (char*)nullptr);
		_exit(127);
	}
	if (nodePid < 0) {
		fprintf(stderr, "failed to spawn node\n");
		return 1;
	}

	int failures = 0;
	try {
		// -- client stack -------------------------------------------------
		static microStore::Adapters::UniversalFileSystem filesystem;
		RNS::Utilities::OS::register_filesystem(filesystem);

		static UdpPointInterface* udp = new UdpPointInterface("client-udp", clientPort, "127.0.0.1", nodePort);
		if (!udp->start()) {
			fprintf(stderr, "FAIL: failed to bind UDP port %d\n", clientPort);
			kill(nodePid, SIGTERM);
			return 1;
		}
		RNS::Interface udp_handle(udp);
		RNS::Transport::register_interface(udp_handle);

		RNS::Reticulum reticulum = RNS::Reticulum();
		reticulum.transport_enabled(true);
		reticulum.start();

		// Test-cheap announce stamp economics (see TestStampPolicy.h) — the
		// default value-25 announce stamp would take ~60 s of CPU before the
		// announce even leaves this process.
		RrcpTest::applyStampPolicy();

		Rrcp::PosixFs fs;
		RNS::Identity identity(true);
		Rrcp::Spool spool(&fs, spoolPath);
		fs.mkdirs(sharePath);
		Rrcp::SyncIndex index("notes", sharePath, "nodea");
		Rrcp::SyncEngine engine(index, sharePath, &fs);
		Rrcp::Bytes ownerFullPub = hexBytes(ownerFullPubHex);
		Rrcp::ShareAuthority authority("notes", hexBytes(ownerKeyHex),
			Rrcp::ownerHashFromPublicKey(ownerFullPub), hexBytes(saltHex));
		Rrcp::Bytes ownerEdPub(ownerFullPub.begin() + 32, ownerFullPub.end());
		Rrcp::SharePolicy policy(Rrcp::ownerHashFromPublicKey(ownerFullPub),
			hexBytes(saltHex), ownerEdPub);
		std::map<std::string, Rrcp::Handler> handlers =
			Rrcp::buildHandlers({ { "notes", Rrcp::ShareMount{ &engine, &authority, "" } } },
				spool, identity.hash().toHex());
		Rrcp::Dispatcher dispatcher(&spool, &policy, handlers);
		Rrcp::Transport transport(identity, &spool, &dispatcher, reticulum);

		const std::string docContent(512, 'p'); // > SMALL_JOB_BYTES
		fs.writeFile(Rrcp::joinPath(sharePath, "chapter-3.md"), Rrcp::Bytes(docContent.begin(), docContent.end()));
		engine.scan();

		// wait for the node's discovery file
		std::string destHex;
		const double fileDeadline = RNS::Utilities::OS::time() + 15.0;
		while (RNS::Utilities::OS::time() < fileDeadline) {
			reticulum.loop();
			if (fs.isFile(peerFile)) {
				Rrcp::Bytes data = fs.readFile(peerFile);
				destHex.assign(data.begin(), data.end());
				break;
			}
			RNS::Utilities::OS::sleep(0.05);
		}
		if (destHex.empty()) {
			fprintf(stderr, "FAIL: node never published its discovery file\n");
			kill(nodePid, SIGTERM);
			return 1;
		}
		while (!destHex.empty() && destHex.back() == '\n') {
			destHex.pop_back();
		}
		printf("node at %s\n", destHex.c_str());

		// aim the manifest at the node's transport destination hash and
		// wait for its path to propagate
		RNS::Bytes destHash;
		destHash.assignHex(destHex.c_str());
		// the node publishes the discovery file before (or racing) its first
		// announce reaching us over the UDP interface — poll for the recall
		// instead of trusting one shot (CI runners are slower than local).
		// NOTE: default-constructed RNS::Identity generates a fresh random
		// identity (truthy!), so only assign from recall and test after.
		RNS::Identity remote;
		const double recallDeadline = RNS::Utilities::OS::time() + 15.0;
		while (RNS::Utilities::OS::time() < recallDeadline) {
			reticulum.loop();
			remote = RNS::Identity::recall(destHash);
			if (remote) break;
			RNS::Utilities::OS::sleep(0.05);
		}
		if (!remote) {
			fprintf(stderr, "FAIL: could not recall the node identity\n");
			kill(nodePid, SIGTERM);
			return 1;
		}
		const RNS::Bytes transportDest =
			RNS::Destination::hash_from_name_and_identity("rrcp.transport", remote);
		// a small manifest job (grade A, link.request path) plus the bulk
		// delta job (grade G, Resource path), both addressed to the node's
		// transport destination hash (real-clock timestamps: these are
		// live-transfer jobs, not byte-parity fixtures)
		const uint32_t stamp = (uint32_t)time(nullptr);
		spool.enqueue(Rrcp::manifestEnvelope(engine, authority,
			identity.hash().toHex(), transportDest.toHex(), Rrcp::DEFAULT_TTL, stamp));
		// and queue the bulk delta toward the same destination
		Rrcp::Bytes delta = engine.buildPushDelta({ index.entries.at("chapter-3.md") });
		if (delta.empty()) {
			fprintf(stderr, "FAIL: no delta built for the changed file\n");
			kill(nodePid, SIGTERM);
			return 1;
		}
		std::map<std::string, std::string> fields;
		fields["v"] = "1";
		fields["id"] = Rrcp::randomJobId();
		fields["grade"] = "G";
		fields["src"] = identity.hash().toHex();
		fields["dst"] = transportDest.toHex();
		fields["created"] = std::to_string(stamp);
		fields["ttl"] = std::to_string(Rrcp::DEFAULT_TTL);
		fields["cmd"] = "sync-delta";
		fields["args"] = "share=notes";
		// the cap grants the sender's link identity (\u00a75: caps are
		// granted against RNS Identity hashes, attested over the link)
		fields["cap"] = authority.mint(
			Rrcp::RELATION_WRITE, Rrcp::bytesFromRns(identity.hash())
		);
		Rrcp::Envelope bulk(fields, delta);
		spool.enqueue(bulk);


		// path discovery (pump until the announce lands)
		bool hasPath = false;
		const double pathDeadline = RNS::Utilities::OS::time() + 15.0;
		while (RNS::Utilities::OS::time() < pathDeadline) {
			reticulum.loop();
			if (RNS::Transport::has_path(transportDest)) {
				hasPath = true;
				break;
			}
			RNS::Utilities::OS::sleep(0.05);
		}
		if (!hasPath) {
			fprintf(stderr, "FAIL: no path to the node destination "
				"(announces=%u packets_rx=%u packets_tx=%u paths_added=%u)\n",
				RNS::Transport::announces_received(), RNS::Transport::packets_received(),
				RNS::Transport::packets_sent(), RNS::Transport::paths_added());
			kill(nodePid, SIGTERM);
			return 1;
		}

		RNS::Link link = transport.connect(transportDest);
		if (!link) {
			fprintf(stderr, "FAIL: link did not establish\n");
			kill(nodePid, SIGTERM);
			return 1;
		}
		std::vector<std::string> sent = transport.drain(link);
		printf("drained %zu jobs\n", sent.size());
		if (sent.size() != 2) {
			fprintf(stderr, "FAIL: expected 2 jobs sent, got %zu\n", sent.size());
			failures++;
		}

		// the node applied both: manifest decision + delta write, and the
		// node's share copy is byte-identical to the parent's (both
		// processes share the base directory)
		if (!waitForReportLine(reportFile, "manifest pull=", reticulum, 30.0)) {
			fprintf(stderr, "FAIL: manifest never processed at the node\n");
			failures++;
		}
		if (!waitForReportLine(reportFile, "delta written=[", reticulum, 30.0)) {
			fprintf(stderr, "FAIL: delta never applied at the node\n");
			failures++;
		}
		Rrcp::Bytes expected = Rrcp::Bytes(docContent.begin(), docContent.end());
		Rrcp::Bytes converged;
		try {
			converged = fs.readFile(Rrcp::joinPath(sharePath, "chapter-3.md"));
		} catch (const std::exception&) {
			converged.clear();
		}
		if (converged.size() != expected.size() ||
		    std::memcmp(converged.data(), expected.data(), expected.size()) != 0) {
			fprintf(stderr, "FAIL: the node's share copy diverged (%zu vs %zu bytes)\n",
				converged.size(), expected.size());
			failures++;
		}
		if (failures == 0) {
			printf("PASS: manifest + bulk delta converged over the link\n");
		}
	} catch (const std::exception& exc) {
		fprintf(stderr, "FAIL: exception: %s\n", exc.what());
		failures++;
	}

	kill(nodePid, SIGTERM);
	int status = 0;
	waitpid(nodePid, &status, 0);
	if (failures > 0) {
		FILE* fh = fopen(nodeLog.c_str(), "r");
		if (fh != nullptr) {
			char line[512];
			while (fgets(line, sizeof(line), fh) != nullptr) {
				fprintf(stderr, "node: %s", line);
			}
			fclose(fh);
		}
		return 1;
	}
	return 0;
}
