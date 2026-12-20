/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Out-of-band provisioning pair — SPEC.md §9.4.
 *
 * A receiver with no policy state fails closed: every ``cap``
 * verification and every Delta ingest is rejected until the store holds
 * at least one trust anchor. The initial anchor set — and the spool's
 * namespace salt where the deployment uses one — is therefore a local
 * provisioning act: written to the spool's ``state/`` by a provisioning
 * tool, or carried on the sneakernet mount itself, never received as
 * unsealed network traffic.
 *
 * The pair lives in the spool's state directory:
 *
 * - ``<spoolRoot>/state/anchors`` — trusted owner identity hashes, one
 *   32-hex value per line; empty lines are skipped. An **absent** file
 *   anchors the local identity alone (a fresh node is its own trust
 *   anchor, matching the dacar CLI's fresh-store convention); an
 *   **empty** file anchors nobody and the policy fails closed.
 * - ``<spoolRoot>/state/cap-salt`` — the 32-byte namespace salt as 64
 *   hex characters.
 *
 * Resolution order everywhere: the state files are the spool's durable
 * provisioned state and win over CLI arguments; the CLI arguments are
 * the fallback for nodes provisioned purely from the command line.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#pragma once

#include <optional>

#include "Auth.h"
#include "Fs.h"

namespace Rrcp {

	// File names inside ``state/``.
	constexpr const char* ANCHORS_FILE = "anchors";
	constexpr const char* SALT_FILE = "cap-salt";

	std::string anchorsPath(const std::string& spoolRoot);
	std::string saltPath(const std::string& spoolRoot);

	// The provisioned anchor hashes; nullopt when the anchors file is
	// absent (the caller falls back to the local identity). An empty
	// vector is the fail-closed state. Throws Rrcp::Error on malformed
	// lines — §9.4 is a local provisioning act, so a malformed file is an
	// operator error, never network input.
	std::optional<std::vector<Bytes>> loadAnchors(FileSystem& fs, const std::string& spoolRoot);

	// The provisioned namespace salt; nullopt when the cap-salt file is
	// absent. Throws Rrcp::Error on malformed content.
	std::optional<Bytes> loadSalt(FileSystem& fs, const std::string& spoolRoot);

	// Provision the anchors file (one 32-hex hash per line; an empty
	// vector writes the fail-closed empty file).
	void writeAnchors(FileSystem& fs, const std::string& spoolRoot, const std::vector<Bytes>& hashes);

	// Provision the cap-salt file (64 hex characters).
	void writeSalt(FileSystem& fs, const std::string& spoolRoot, const Bytes& salt);

	// Build the receiver-side SharePolicy from the provisioning pair,
	// falling back to the node's own identity when the anchors file is
	// absent (§9.4). *ownerHash* / *salt* are the CLI-provided fallbacks;
	// *identityHash* is the local node's own 16-byte identity hash (the
	// anchor when no anchors file exists). Keys for the anchored issuers
	// arrive through *ownerKeys* (anchor hash hex → 32-byte Ed25519 key);
	// anchors without a locally known key deny everything until the
	// issuer is recalled from RNS or provisioned.
	SharePolicy policyFromSpool(
		FileSystem& fs,
		const std::string& spoolRoot,
		const Bytes& ownerHash = Bytes(),
		const Bytes& salt = Bytes(),
		const std::map<std::string, Bytes>& ownerKeys = {},
		const Bytes& identityHash = Bytes()
	);

}
