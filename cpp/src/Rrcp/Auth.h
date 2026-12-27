/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Dacar-backed capability enforcement — SPEC.md §3.1 ``cap`` and §5.
 *
 * Every sync share is a Dacar object named ``rrcp:sync:<share>`` with two
 * relations: ``read`` (pull files from the share) and ``write`` (push
 * manifests and deltas into the share). A share's owner issues signed
 * Dacar GRANT operations to peer identity hashes; the msgpack transport
 * payload of the signed operation travels in the envelope ``cap`` header
 * as a base64url token, exactly as the spec's "base64url-or-hex dacar
 * token" allows.
 *
 * Receivers enforce without any bypass: the token must unpack, its
 * signature must verify against the node's keyring, and the grant chain
 * must evaluate ALLOW on the receiver's replicated Dacar state for the
 * (object, relation, sender) triple.
 *
 * Authorization resolves through the sibling Dacar C++ library — same
 * stack as ../dacar/cpp, so grant operations minted by the Python/JS
 * implementations, the dacar CLI, or this port verify on all others.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#pragma once

#include <map>

#include <string>

#include "Bytes.h"
#include "Error.h"

#include <Dacar/Config.h>
#include <Dacar/Crdt.h>
#include <Dacar/Engine.h>
#include <Dacar/Hlc.h>
#include <Dacar/Namespace.h>
#include <Dacar/Operation.h>
#include <Dacar/Tuple.h>
#include <Dacar/Verifier.h>

namespace Rrcp {

	// Prefix of the Dacar object label for every synced share (§3.1 args).
	constexpr const char* SYNC_OBJECT_PREFIX = "rrcp:sync";

	// Prefix of the Dacar object label for remote-execution commands: a
	// node must hold an ``execute`` grant on ``rrcp:cmd:<cmd>`` to invoke it.
	constexpr const char* CMD_OBJECT_PREFIX = "rrcp:cmd";

	// Prefix of the Dacar object label for content-sync collections
	// (profiles/content-sync.md §6): the gateway holds ``write``, clients
	// ``read``.
	constexpr const char* CONTENT_OBJECT_PREFIX = "rrcp:content";

	// Relation for pulling files from a share (§6.2 sync-pull).
	constexpr const char* RELATION_READ = "read";

	// Relation for pushing manifests and deltas into a share (§6.2).
	constexpr const char* RELATION_WRITE = "write";

	// Relation for invoking a remote-execution command.
	constexpr const char* RELATION_EXECUTE = "execute";

	// Administrative records (custody signals, disposition reports) that
	// ride the protocol itself and are not user-invokable commands.
	bool isInfrastructureCommand(const std::string& cmd);

	// Return the share relation *cmd* requires, or nullptr if not
	// share-scoped (§5 scope examples).
	const char* requiredRelation(const std::string& cmd);

	// The content collection a content-* command's arguments name (§4.1):
	// not carried in the envelope args — derived from the slot naming
	// convention, with an explicit ``collection=`` arg as the override.
	// ``feed-*`` slots map to ``feeds``, ``weather`` and ``tides-*`` slots
	// to ``weather``, anything else to the ``collection=`` arg or
	// ``feeds``. Mirrors python/rrcp/auth.py content_collection.
	std::string contentCollection(const std::map<std::string, std::string>& args);

	// The Dacar object label for *share* (e.g. ``rrcp:sync:notes``).
	std::string shareObject(const std::string& share);

	// Dacar issuer hash for an RNS identity's public key: SHA-256 over the
	// full 64-byte key (X25519 ‖ Ed25519), truncated to 16 bytes — exactly
	// RNS.Identity.hash and the dacar CLI's issuer convention. Throws
	// Rrcp::Error on a key that is not 64 bytes.
	Bytes ownerHashFromPublicKey(const Bytes& publicKey);

	// What a command needs authorized before a handler may run.
	enum class AuthRequirement {
		None,      // infrastructure record: no grant evaluated
		Required,  // objectId/relation filled in
		Malformed, // e.g. a sync verb without a share arg
	};

	struct AuthTarget {
		std::string objectId;
		std::string relation;
	};

	/*
	A mount lacks the provisioned cap token a mint asked for — the
	Python KeyError("no provisioned …") and the JavaScript MissingCapError.
	*/
	class MissingCapError : public Error {
		public:
			explicit MissingCapError(const std::string& message) : Error(message) {}
	};

	// Return what *cmd* must be authorized for (§5). Sync verbs authorize
	// against ``rrcp:sync:<share>`` with the relation the verb needs;
	// content-sync authorizes the sender's ``write`` on
	// ``rrcp:content:<collection>`` (only the gateway holds write) and
	// content-pull the recipient's ``read``; every other user command
	// authorizes against ``rrcp:cmd:<cmd>`` with ``execute``;
	// infrastructure records need no grant.
	AuthRequirement authorizationTarget(
		const std::string& cmd,
		const std::map<std::string, std::string>& args,
		AuthTarget& out
	);

	// Return the base64url ``cap`` header value for a signed *operation*.
	std::string encodeCap(const Dacar::Operation& operation);

	// Convert an RNS::Bytes buffer into the Rrcp::Bytes seam type (used at
	// the transport boundary).
	Bytes bytesFromRns(const RNS::Bytes& data);
	std::string encodeCap(const Dacar::Operation& operation);

	// Unpack a ``cap`` header value into an Operation (§3.1 allows
	// base64url-or-hex tokens; hex is what the dacar CLI's
	// ``grant --no-apply -o`` emits). Whitespace around the token is
	// tolerated. Throws AuthorizationError on any malformed token.
	Dacar::Operation decodeCap(const std::string& value);

	// Explicit HLC for deterministic minting (tests, fixtures); 0 means
	// "use the wall clock".
	constexpr uint64_t HLC_FROM_CLOCK = 0;

	/*
	The minting interface the daemon's share mounts hold: either an
	owner-key ShareAuthority (mints fresh signed grants) or a
	ProvisionedCaps adapter (replays canned tokens) — the call sites are
	identical, mirroring the Python interface twin.
	*/
	class CapMinter {
		public:
			virtual ~CapMinter() = default;
			virtual std::string mint(
				const std::string& relation, const Bytes& granteeHash, uint64_t hlc = HLC_FROM_CLOCK
			) = 0;
	};

	/*
	Issues capability grants for a share on behalf of its owner.

	Holds the owner's Ed25519 signing key and identity hash: the hash is
	the Dacar trust anchor / issuer hash, the key signs grant operations.
	Receivers pin the owner's identity hash and Ed25519 public key plus
	the namespace salt out-of-band.
	*/
	class ShareAuthority : public CapMinter {
		public:
			// *privateKey* is the raw 32-byte Ed25519 seed; *ownerHash* the
			// 16-byte identity hash (see ownerHashFromPublicKey); *salt* the
			// 32-byte namespace privacy salt.
			ShareAuthority(
				const std::string& share,
				const Bytes& privateKey,
				const Bytes& ownerHash,
				const Bytes& salt
			);

			const std::string& share() const { return _share; }
			const std::string& objectId() const { return _objectId; }
			const Bytes& ownerHash() const { return _ownerHash; }
			const Bytes& salt() const { return _salt; }

			// Mint a signed GRANT operation on this share, base64url-encoded.
			std::string mint(const std::string& relation, const Bytes& granteeHash, uint64_t hlc = HLC_FROM_CLOCK);

			// Mint an ``execute`` grant for a remote-execution command.
			std::string mintCommand(const std::string& cmd, const Bytes& granteeHash, uint64_t hlc = HLC_FROM_CLOCK);

			// Mint a signed GRANT operation on an arbitrary object.
			std::string mintGrant(
				const std::string& objectId,
				const std::string& relation,
				const Bytes& granteeHash,
				uint64_t hlc = HLC_FROM_CLOCK
			);

			// Mint a signed REVOKE operation, base64url-encoded.
			std::string revoke(const std::string& relation, const Bytes& granteeHash, uint64_t hlc = HLC_FROM_CLOCK);

		private:
			std::string issue(
				const std::string& objectId,
				const std::string& relation,
				const Bytes& granteeHash,
				Dacar::Action action,
				uint64_t hlc
			);

			std::string _share;
			std::string _objectId;
			Bytes _ownerHash;
			Bytes _salt;
			Dacar::NamespaceHasher _hasher;
			RNS::Cryptography::Ed25519PrivateKey::Ptr _key;
	};

	/*
	Receiver-side replicated policy for shares under one namespace salt.

	``authorizeObject`` applies verified capability operations into the
	local CRDT state and then evaluates the request against it, so grants
	issued while this node was offline still authorize — and revocations
	with a newer HLC win over replayed grants (LWW-Element-Set semantics).
	*/
	class SharePolicy {
		public:
			// *ownerHash* is the 16-byte trust anchor; *ownerPublicKey* the
			// 32-byte Ed25519 verification key pinned out-of-band (empty to
			// resolve through an externally populated keyring instead).
			SharePolicy(const Bytes& ownerHash, const Bytes& salt, const Bytes& ownerPublicKey = Bytes());

			// Multi-anchor policy (§9.4 provisioning pair): *anchors* are
			// trusted issuer hashes, *ownerKeys* maps anchor hash → the
			// issuer's 32-byte Ed25519 key (hex-keyed by convenience). An
			// empty anchor set builds a fail-closed policy: every authorize
			// fails until the receiver is provisioned.
			SharePolicy(
				const std::vector<Bytes>& anchors,
				const Bytes& salt,
				const std::map<std::string, Bytes>& ownerKeys = {}
			);

			Dacar::StateVector& state() { return _state; }
			const Bytes& salt() const { return _salt; }
			const std::vector<Bytes>& anchors() const { return _anchors; }
			Dacar::Keyring& keyring() { return _keyring; }
			Dacar::Engine* engine() { return _engine.get(); }

			// Verify and apply a policy update (e.g. a REVOKE) into local
			// state. Policy updates travel over any available channel —
			// synced Dacar state, a grade-0 admin envelope, sneakernet —
			// never as a job's own capability.
			void applyPolicy(const std::string& capValue);

			// Verify-on-ingest and apply one Dacar §5.3 operation into
			// local state — the ingest path for policy deltas carried by
			// the §9 ``cmd=lxm`` handler. The signature must verify against
			// the keyring before the CRDT state may mutate. Throws
			// AuthorizationError — callers drop the delta, never silently
			// accept it.
			void applyOperation(const Dacar::Operation& operation);

			// Authorize a share-scoped *cmd* (convenience over
			// authorizeObject).
			void authorize(
				const std::string& cmd,
				const std::string& capValue,
				const Bytes& senderHash,
				const std::string& share
			);

			// Authorize *relation* on *objectId* for *senderHash*. Throws
			// AuthorizationError when the cap token does not prove the grant.
			void authorizeObject(
				const std::string& objectId,
				const std::string& relation,
				const std::string& capValue,
				const Bytes& senderHash
			);

			// Authorize without applying the operation into local state
			// (used by ProvisionedCaps's fail-fast provisioning check).
			void evaluateObject(
				const std::string& objectId,
				const std::string& relation,
				const std::string& capValue,
				const Bytes& senderHash
			);


	private:
			std::vector<Bytes> _anchors;
			Bytes _ownerHash;
			Bytes _salt;
			Dacar::Config _config;
			Dacar::StateVector _state;
			Dacar::Keyring _keyring;
			std::unique_ptr<Dacar::Engine> _engine;
	};

	/*
	Pre-minted capability tokens for a node that does not hold the owner
	key — the finer-grained distribution model.

	Tokens are signed GRANT operations minted out-of-band, e.g. by the
	dacar CLI (``dacar grant <peer> write rrcp:sync:notes --no-apply``) or
	an owner's ShareAuthority, and labeled by the relation they grant. On
	load, share-relation tokens are verified against the pinned owner key
	and checked to actually grant this node's identity on the share, so a
	mistyped or stale token fails fast at startup instead of producing
	jobs that every receiver rejects. Execute tokens are
	signature-verified only — the receiving side enforces the command
	object.
	*/
	class ProvisionedCaps : public CapMinter {
		public:
			// *share* of empty skips the fail-fast share check (a node that
			// holds only execute tokens, or a multi-share provision that is
			// checked per share elsewhere).
			ProvisionedCaps(
				const Bytes& ownerHash,
				const Bytes& salt,
				const Bytes& ownerPublicKey,
				const Bytes& identityHash,
				const std::string& share = "",
				const std::map<std::string, std::string>& caps = {}
			);

			// Interface twin of ShareAuthority::mint: the provisioned token
			// for *relation*. Throws Rrcp::Error when none is provisioned.
			std::string mint(
				const std::string& relation, const Bytes& granteeHash, uint64_t hlc = HLC_FROM_CLOCK
			) override;

			// Interface twin of ShareAuthority::mintGrant.
			std::string mintGrant(
				const std::string& objectId,
				const std::string& relation,
				const Bytes& granteeHash
			);

			// Interface twin of ShareAuthority::mintCommand.
			std::string mintCommand(const std::string& cmd, const Bytes& granteeHash);

		private:
			std::string grant(const std::string& relation);

			std::map<std::string, std::string> _tokens;
	};

	struct ParsedCaps {
		std::map<std::string, std::string> unlabeled;  // relation -> token
		std::map<std::string, std::map<std::string, std::string>> labeled;  // share -> {relation: token}
	};

	/*
	Parse ``--cap`` provisions into unlabeled and share-labeled maps.

	``write=TOKEN`` labels only the relation; ``notes/write=TOKEN`` also
	names the share it grants (share names are slugs, so the ``/``
	disambiguates). Unlabeled provisions are only valid when exactly one
	share is mounted. Recognized relations are the share relations
	(``read``, ``write``) and ``execute`` for remote-execution commands.

	Throws Rrcp::Error on a malformed provision, an unknown relation, a
	whitespace-bearing token, or a duplicate label.
	*/
	ParsedCaps parseCaps(const std::vector<std::string>& values);

}
