/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Sealed LXMF Paper Message seal/unseal — SPEC.md §9 (``cmd=lxm``).
 *
 * The ``cmd=lxm`` handler's payloads are upstream LXMF paper packets: a
 * 16-byte ``lxmf.delivery`` destination hash followed by the destination's
 * RNS identity encryption (ephemeral X25519 ECDH, HKDF-SHA256, Fernet
 * AES-128-CBC + HMAC) of the clear form ``source_hash(16) ‖ signature(64) ‖
 * msgpack[timestamp, title, content, fields]``. Canonical implementation:
 * python/rrcp/paper.py; this port builds the container over microReticulum's
 * Identity cryptography (the same suite RNS.Identity.encrypt/decrypt
 * delegate to) with an in-tree canonical msgpack encoder for the payload
 * container, byte-identical with the Python port and the upstream format.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#pragma once

#include <functional>

#include <map>

#include <string>

#include "Bytes.h"
#include "Error.h"

#include <microReticulum/Identity.h>

namespace Rrcp {

	// A paper payload is malformed, undecryptable, or not paper at all.
	class PaperError : public Error {
		public:
			explicit PaperError(const std::string& message) : Error(message) {}
	};

	// The ``lxmf.delivery`` destination every paper packet addresses.
	constexpr const char* PAPER_DELIVERY_FULL_NAME = "lxmf.delivery";

	// Destination hash length (truncated identity hash).
	constexpr size_t PAPER_DESTINATION_LENGTH = 16;

	// Ed25519 signature length.
	constexpr size_t PAPER_SIGNATURE_LENGTH = 64;

	// X25519 ephemeral public key length preceding every ciphertext token.
	constexpr size_t PAPER_EPHEMERAL_KEY_LENGTH = 32;

	// Paper packets always start with the clear destination hash followed
	// by the ephemeral key and at least one Fernet byte.
	constexpr size_t PAPER_MIN_PACKET_LENGTH =
		PAPER_DESTINATION_LENGTH + PAPER_EPHEMERAL_KEY_LENGTH + 1;

	// ``lxm://`` URI scheme prefix for paper messages (upstream LXMF).
	constexpr const char* PAPER_URI_PREFIX = "lxm://";

	// LXMF titles the §9 title dispatch routes; anything else is local
	// policy.
	constexpr const char* TITLE_DACAR_DELTA = "dacar/sync/delta";
	constexpr const char* TITLE_DACAR_BATCH = "dacar/sync/batch";

	// Resolve the paper sender's RNS Identity for honest signature
	// reporting (the host's known-destinations table); an unresolvable
	// sender leaves the signature verdict unknown. The resolver may
	// return a null Identity.
	using IdentityResolver = std::function<RNS::Identity(const Bytes& sourceHash)>;

	// One unsealed paper message: its LXMF fields and signature status.
	// ``signatureValid`` is tri-state: true/false/unknown — reported
	// honestly (factotum-like.md §4.3) and never gating delivery (SPEC.md
	// §9.2): the enclosed Dacar delta's own signature is the sole
	// authority on any grant it carries.
	struct UnsealedPaper {
		Bytes destHash;
		Bytes sourceHash;
		Bytes signature;
		double timestamp = 0.0;
		std::string title;
		Bytes content;
		// The raw msgpack slice of the fields element (kept raw so the
		// canonical signature container can reassemble without
		// re-serializing; handlers decode what they need).
		Bytes fieldsRaw;
		// -1 unknown, 0 invalid, 1 valid
		int signatureValid = -1;

		bool hasSignatureVerdict() const { return signatureValid >= 0; }
		bool isSignatureValid() const { return signatureValid == 1; }
	};

	// The 16-byte ``lxmf.delivery`` destination hash for *identity*:
	// SHA256(SHA256("lxmf.delivery")[:10] ‖ identityHash)[:16] — the
	// Python ``Destination.hash_from_name_and_identity`` derivation.
	Bytes deliveryDestinationHash(const RNS::Identity& identity);

	// RNS::Bytes ↔ Rrcp::Bytes seam conversions for the microReticulum
	// cryptography calls (mirrors Auth.cpp's seam helpers).
	RNS::Bytes toRns(const Bytes& data);
	Bytes fromRns(const RNS::Bytes& data);

	// Pack the LXMF payload: fixarray(4) of [float64 timestamp, bin title,
	// bin content, map fields] — the canonical umsgpack encoding the
	// upstream LXMF library produces (timestamps always float64,
	// title/content always bin, string inputs UTF-8 → bin).
	Bytes packPayload(
		double timestamp,
		const Bytes& title,
		const Bytes& content,
		const std::map<std::string, Bytes>& fields
	);

	// Encode bytes as a msgpack bin (bin8 / bin16 / bin32) — part of the
	// canonical container encoding, exposed for the stamped-container
	// tests.
	Bytes packBin(const Bytes& data);

	// Build the clear LXMF packet: ``dest_hash(16) ‖ source_hash(16) ‖
	// signature(64) ‖ payload`` — Ed25519 over
	// ``hashed_part ‖ full_hash(hashed_part)``.
	Bytes packLxmf(
		const RNS::Identity& recipient,
		const RNS::Identity& sender,
		const std::string& title,
		const Bytes& content,
		const std::map<std::string, Bytes>& fields,
		double timestamp
	);

	// Seal a title/content pair into a paper packet for *recipient*:
	// ``dest_hash(16) ‖ identity_encrypt(clear form sans dest hash)``, the
	// same wire form the upstream LXMF library's PAPER delivery produces.
	Bytes seal(
		const RNS::Identity& recipient,
		const RNS::Identity& sender,
		const std::string& title,
		const Bytes& content,
		const std::map<std::string, Bytes>& fields,
		double timestamp
	);

	// Encode a msgpack array of bin elements (what the
	// ``dacar/sync/batch`` title wraps: one raw operation payload per
	// element).
	Bytes packBinArray(const std::vector<Bytes>& elements);

	// Decode a msgpack array into the raw element slices (what the batch
	// dispatch iterates). Throws PaperError when *data* is not a msgpack
	// array.
	std::vector<Bytes> msgpackArrayElements(const Bytes& data);

	// Return the ``lxm://`` URI of a sealed packet (URL-safe base64,
	// padding stripped).
	std::string sealUri(const Bytes& packet);

	// Normalize an envelope payload into paper packet bytes: the raw
	// packet bytes or an ``lxm://`` URI (whitespace trimmed, padding
	// tolerated) — the same dual form factotum's unseal accepts. Throws
	// PaperError otherwise.
	Bytes parsePayload(const Bytes& payload);

	// Unseal a paper packet with the local node's RNS identity. Throws
	// PaperError when the payload is malformed or does not decrypt under
	// *localIdentity*'s ``lxmf.delivery`` destination. The resolver, when
	// set, resolves the sender identity for the signature verdict.
	UnsealedPaper unseal(
		const Bytes& payload,
		const RNS::Identity& localIdentity,
		const IdentityResolver& resolver = nullptr
	);

}
