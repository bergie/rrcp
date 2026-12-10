/*
 * RRCP C++ port — standalone RRCP node for the two-process transport
 * interop test over UDP loopback (SPEC.md §4.1).
 *
 * A second Reticulum stack in its own process: RNS keeps process-global
 * transport state, so a second full Reticulum cannot live in the test
 * process. The node is provisioned with the share owner's keyset (the
 * same deterministic owner the test parent mints caps with), announces
 * its transport destination, then ingests and dispatches inbound jobs
 * against its local share. Progress is reported via files so the parent
 * can assert on outcomes without IPC.
 *
 * usage: rrcp_node <listen_port> <remote_port> <spool_root> <share_root>
 *                  <node_name> <owner_key_hex> <owner_full_pub_hex> <salt_hex>
 *                  <peer_file> <report_file> [seconds]
 *
 * Writes "<dest_hash_hex>" to <peer_file> once announced (the peer's
 * discovery cue), appplies inbound jobs, appends outcome lines to
 * <report_file>:
 *
 *     manifest pull=<paths> conflicts=<paths> delta=<bytes>
 *     delta written=<paths> deleted=<paths>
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

#include <signal.h>
#include <unistd.h>

static volatile bool running = true;

static void on_signal(int) {
	running = false;
}

static Rrcp::Bytes hexBytes(const std::string& hex) {
	Rrcp::Bytes out;
	if (!Rrcp::hexToBytes(hex, out)) {
		fprintf(stderr, "rrcp_node: malformed hex argument\n");
		exit(2);
	}
	return out;
}

static void report(const std::string& reportFile, const std::string& line) {
	FILE* handle = fopen(reportFile.c_str(), "a");
	if (handle != nullptr) {
		fprintf(handle, "%s\n", line.c_str());
		fclose(handle);
	}
}

int main(int argc, char** argv) {
	if (argc < 11) {
		fprintf(
			stderr,
			"usage: rrcp_node <listen_port> <remote_port> <spool_root> <share_root>"
			" <node_name> <owner_key_hex> <owner_full_pub_hex> <salt_hex>"
			" <peer_file> <report_file> [seconds]\n"
		);
		return 2;
	}
	const int listenPort = std::atoi(argv[1]);
	const int remotePort = std::atoi(argv[2]);
	const std::string spoolRoot = argv[3];
	const std::string shareRoot = argv[4];
	const std::string nodeName = argv[5];
	const Rrcp::Bytes ownerKey = hexBytes(argv[6]);
	const Rrcp::Bytes ownerFullPub = hexBytes(argv[7]);
	const Rrcp::Bytes salt = hexBytes(argv[8]);
	const std::string peerFile = argv[9];
	const std::string reportFile = argv[10];
	const double runSeconds = argc > 11 ? std::atof(argv[11]) : 120.0;
	const int64_t pinnedNow = argc > 12 ? (int64_t)std::atoll(argv[12]) : -1;

	signal(SIGTERM, on_signal);
	signal(SIGINT, on_signal);

	// Scratch CWD (microStore's PosixFileSystem is CWD-relative on native).
	char tmpl[] = "/tmp/rrcp-node-XXXXXX";
	char* dir = mkdtemp(tmpl);
	if (dir == nullptr) {
		fprintf(stderr, "rrcp_node: mkdtemp failed\n");
		return 1;
	}
	if (chdir(dir) != 0) {
		return 1;
	}

	static microStore::Adapters::UniversalFileSystem filesystem;
	RNS::Utilities::OS::register_filesystem(filesystem);

	static UdpPointInterface* udp = new UdpPointInterface("node-udp", listenPort, "127.0.0.1", remotePort);
	if (!udp->start()) {
		fprintf(stderr, "rrcp_node: failed to bind UDP port %d\n", listenPort);
		return 1;
	}
	RNS::Interface udp_handle(udp);
	RNS::Transport::register_interface(udp_handle);

	RNS::Reticulum reticulum = RNS::Reticulum();
	reticulum.transport_enabled(true);
	reticulum.start();

	// Test-cheap announce stamp economics (see TestStampPolicy.h) — must
	// match the client's, or its stamped announce is dropped there.
	RrcpTest::applyStampPolicy();

	Rrcp::PosixFs fs;
	Rrcp::Spool spool(&fs, spoolRoot);
	RNS::Identity identity(true);

	if (ownerFullPub.size() != 64) {
		fprintf(stderr, "rrcp_node: the owner public key is a 64-byte RNS key (128 hex chars)\n");
		return 2;
	}
	Rrcp::Bytes ownerPub(ownerFullPub.begin() + 32, ownerFullPub.end());
	Rrcp::SharePolicy policy(Rrcp::ownerHashFromPublicKey(ownerFullPub), salt, ownerPub);

	Rrcp::SyncIndex index("notes", shareRoot, nodeName);
	Rrcp::SyncEngine engine(index, shareRoot, &fs);

	std::map<std::string, Rrcp::Handler> handlers;
	handlers["sync-delta"] = [&engine, &reportFile](
		const Rrcp::Envelope& envelope,
		const std::map<std::string, std::string>& args,
		const Rrcp::HandlerContext&
	) {
		(void)args;
		Rrcp::ApplyResult result = engine.applyDelta(envelope.payload);
		std::string written;
		for (const auto& path : result.written) {
			if (!written.empty()) {
				written += ", ";
			}
			written += "'" + path + "'";
		}
		std::string deleted;
		for (const auto& path : result.deleted) {
			if (!deleted.empty()) {
				deleted += ", ";
			}
			deleted += "'" + path + "'";
		}
		report(reportFile, "delta written=[" + written + "] deleted=[" + deleted + "]");
	};
	handlers["sync-manifest"] = [&engine, &reportFile](
		const Rrcp::Envelope& envelope,
		const std::map<std::string, std::string>& args,
		const Rrcp::HandlerContext&
	) {
		(void)args;
		Rrcp::ManifestDecision decision = engine.receiveManifest(envelope.payload);
		std::string pull;
		for (const auto& path : decision.pull) {
			if (!pull.empty()) {
				pull += ", ";
			}
			pull += "'" + path + "'";
		}
		std::string conflicts;
		for (const auto& path : decision.conflicts) {
			if (!conflicts.empty()) {
				conflicts += ", ";
			}
			conflicts += "'" + path + "'";
		}
		char line[128];
		snprintf(line, sizeof(line), "manifest pull=[%s] conflicts=[%s] delta=%zu",
			pull.c_str(), conflicts.c_str(), decision.delta.size());
		report(reportFile, line);
	};

	Rrcp::Dispatcher dispatcher(&spool, &policy, handlers, pinnedNow);
	Rrcp::Transport transport(identity, &spool, &dispatcher, reticulum, "z", -1,
		Rrcp::CUSTODY_RETRY_SECONDS, pinnedNow);
	fs.writeFile(peerFile, [&transport]() {
		std::string text = transport.destinationHash().toHex() + "\n";
		return Rrcp::Bytes(text.begin(), text.end());
	}());
	transport.announce();
	printf("rrcp_node ready: %s\n", transport.destinationHash().toHex().c_str());
	fflush(stdout);

	// announce periodically: announces are only propagated to interfaces
	// connected at announce time, and the peer may start later (the
	// Python _rrcp_node helper announces on a similar interval)
	const double deadline = RNS::Utilities::OS::time() + runSeconds;
	double nextAnnounce = 0.0;
	while (running && RNS::Utilities::OS::time() < deadline) {
		if (RNS::Utilities::OS::time() >= nextAnnounce) {
			transport.announce();
			nextAnnounce = RNS::Utilities::OS::time() + 2.0;
		}
		reticulum.loop();
		RNS::Utilities::OS::sleep(0.02);
	}
	printf("rrcp_node exiting\n");
	return 0;
}
