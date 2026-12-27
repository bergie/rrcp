/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "Auth.h"

#include <set>

#include "Base64.h"
#include "Bytes.h"
#include "Content.h"
#include "Sha256.h"

#include <microReticulum/Cryptography/Ed25519.h>

namespace Rrcp {

	namespace {

		const char* INFRASTRUCTURE[] = { "rrcp-ccs", "rrcp-report" };

		struct RelationMapping {
			const char* cmd;
			const char* relation;
		};

		const RelationMapping RELATIONS[] = {
			{ "sync-manifest", RELATION_WRITE },
			{ "sync-delta", RELATION_WRITE },
			{ "sync-pull", RELATION_READ },
		};

		RNS::Bytes toRns(const Bytes& data) {
			return RNS::Bytes(data.data(), data.size());
		}

		Bytes fromRns(const RNS::Bytes& data) {
			return Bytes(data.data(), data.data() + data.size());
		}

	}

	bool isInfrastructureCommand(const std::string& cmd) {
		for (const char* name : INFRASTRUCTURE) {
			if (cmd == name) {
				return true;
			}
		}
		return false;
	}

	const char* requiredRelation(const std::string& cmd) {
		for (const auto& mapping : RELATIONS) {
			if (cmd == mapping.cmd) {
				return mapping.relation;
			}
		}
		return nullptr;
	}

	std::string shareObject(const std::string& share) {
		return std::string(SYNC_OBJECT_PREFIX) + ":" + share;
	}

	std::string contentCollection(const std::map<std::string, std::string>& args) {
		// precedence: explicit collection= arg, then the slot naming
		// convention, then a content-fetch kind mapping, else feeds
		auto collection = args.find("collection");
		if (collection != args.end() && !collection->second.empty()) {
			return collection->second;
		}
		auto slot = args.find("slot");
		const std::string value = slot != args.end() ? slot->second : "";
		if (value.rfind("feed-", 0) == 0) {
			return "feeds";
		}
		if (value == "weather" || value.rfind("tides-", 0) == 0) {
			return "weather";
		}
		auto kind = args.find("kind");
		const char* byKind = kindCollection(kind != args.end() ? kind->second : "");
		if (byKind != nullptr) {
			return byKind;
		}
		return "feeds";
	}

	Bytes ownerHashFromPublicKey(const Bytes& publicKey) {
		if (publicKey.size() != 64) {
			throw Error(
				"an RNS identity public key is 64 bytes (X25519 ‖ Ed25519), got " +
				std::to_string(publicKey.size())
			);
		}
		Bytes digest = sha256(publicKey);
		return Bytes(digest.begin(), digest.begin() + 16);
	}

	AuthRequirement authorizationTarget(
		const std::string& cmd,
		const std::map<std::string, std::string>& args,
		AuthTarget& out
	) {
		if (isInfrastructureCommand(cmd)) {
			return AuthRequirement::None;
		}
		if (cmd == "content-sync") {
			out.objectId = std::string(CONTENT_OBJECT_PREFIX) + ":" + contentCollection(args);
			out.relation = RELATION_WRITE;
			return AuthRequirement::Required;
		}
		if (cmd == "content-pull") {
			out.objectId = std::string(CONTENT_OBJECT_PREFIX) + ":" + contentCollection(args);
			out.relation = RELATION_READ;
			return AuthRequirement::Required;
		}
		if (cmd == "content-fetch") {
			out.objectId = std::string(CONTENT_OBJECT_PREFIX) + ":" + contentCollection(args);
			out.relation = RELATION_EXECUTE;
			return AuthRequirement::Required;
		}
		const char* relation = requiredRelation(cmd);
		if (relation != nullptr) {
			auto entry = args.find("share");
			if (entry == args.end() || entry->second.empty()) {
				return AuthRequirement::Malformed;
			}
			out.objectId = shareObject(entry->second);
			out.relation = relation;
			return AuthRequirement::Required;
		}
		out.objectId = std::string(CMD_OBJECT_PREFIX) + ":" + cmd;
		out.relation = RELATION_EXECUTE;
		return AuthRequirement::Required;
	}

	std::string encodeCap(const Dacar::Operation& operation) {
		RNS::Bytes payload = operation.to_payload();
		return base64urlEncode(fromRns(payload));
	}

	Bytes bytesFromRns(const RNS::Bytes& data) {
		return Bytes(data.data(), data.data() + data.size());
	}

	Dacar::Operation decodeCap(const std::string& value) {
		if (value.empty()) {
			throw AuthorizationError("missing cap token");
		}
		// whitespace around the token is tolerated
		size_t start = value.find_first_not_of(" \t\r\n");
		size_t end = value.find_last_not_of(" \t\r\n");
		if (start == std::string::npos) {
			throw AuthorizationError("missing cap token");
		}
		std::string token = value.substr(start, end - start + 1);

		Dacar::Operation operation;
		try {
			Bytes decoded = base64urlDecode(token);
			operation = Dacar::Operation::from_payload(toRns(decoded));
			return operation;
		} catch (const std::exception&) {
			// fall through to the hex form (a token may be valid b64url
			// alphabet yet not an operation — e.g. an uppercase hex token)
		}
		Bytes payload;
		if (!hexToBytes(token, payload)) {
			throw AuthorizationError("malformed cap token payload");
		}
		try {
			return Dacar::Operation::from_payload(toRns(payload));
		} catch (const std::exception&) {
			throw AuthorizationError("malformed cap token payload");
		}
	}

	// -- ShareAuthority ------------------------------------------------------

	ShareAuthority::ShareAuthority(
		const std::string& share,
		const Bytes& privateKey,
		const Bytes& ownerHash,
		const Bytes& salt
	) : _share(share),
		_objectId(shareObject(share)),
		_ownerHash(ownerHash),
		_salt(salt),
		_hasher(toRns(salt))
	{
		if (privateKey.size() != 32) {
			throw Error("an Ed25519 private key is 32 bytes");
		}
		if (ownerHash.size() != 16) {
			throw Error("an owner hash is 16 bytes");
		}
		if (salt.size() != Dacar::SALT_SIZE) {
			throw Error("a namespace salt is 32 bytes");
		}
		_key = RNS::Cryptography::Ed25519PrivateKey::from_private_bytes(toRns(privateKey));
	}

	std::string ShareAuthority::mint(const std::string& relation, const Bytes& granteeHash, uint64_t hlc) {
		return mintGrant(_objectId, relation, granteeHash, hlc);
	}

	std::string ShareAuthority::mintCommand(const std::string& cmd, const Bytes& granteeHash, uint64_t hlc) {
		return mintGrant(std::string(CMD_OBJECT_PREFIX) + ":" + cmd, RELATION_EXECUTE, granteeHash, hlc);
	}

	std::string ShareAuthority::mintGrant(
		const std::string& objectId,
		const std::string& relation,
		const Bytes& granteeHash,
		uint64_t hlc
	) {
		return issue(objectId, relation, granteeHash, Dacar::Action::GRANT, hlc);
	}

	std::string ShareAuthority::revoke(const std::string& relation, const Bytes& granteeHash, uint64_t hlc) {
		return issue(_objectId, relation, granteeHash, Dacar::Action::REVOKE, hlc);
	}

	std::string ShareAuthority::issue(
		const std::string& objectId,
		const std::string& relation,
		const Bytes& granteeHash,
		Dacar::Action action,
		uint64_t hlc
	) {
		if (granteeHash.size() != 16) {
			throw Error("a grantee identity hash is 16 bytes");
		}
		Dacar::Tuple tuple = Dacar::Tuple::from_plaintext(
			objectId,
			relation,
			toRns(granteeHash),
			toRns(_ownerHash),
			_hasher
		);
		uint64_t stamp = hlc;
		if (stamp == HLC_FROM_CLOCK) {
			stamp = Dacar::pack(Dacar::physical_now_ms(), 0);
		}
		Dacar::Operation operation(tuple, action, stamp);
		return encodeCap(operation.sign({ _key }));
	}

	// -- SharePolicy ---------------------------------------------------------

	SharePolicy::SharePolicy(
		const std::vector<Bytes>& anchors,
		const Bytes& salt,
		const std::map<std::string, Bytes>& ownerKeys
	) : _anchors(anchors),
		_ownerHash(!anchors.empty() ? anchors.front() : Bytes()),
		_salt(!salt.empty() ? salt : Bytes(Dacar::SALT_SIZE, 0))
	{
		if (!_salt.empty() && _salt.size() != Dacar::SALT_SIZE) {
			throw Error("a namespace salt is 32 bytes");
		}
		if (!anchors.empty()) {
			Dacar::Set<RNS::Bytes> anchorSet;
			for (const Bytes& anchor : anchors) {
				if (anchor.size() != 16) {
					throw Error("an owner hash is 16 bytes");
				}
				anchorSet.insert(toRns(anchor));
			}
			_config = Dacar::Config(anchorSet, toRns(_salt));
			_engine = std::unique_ptr<Dacar::Engine>(new Dacar::Engine(_config, _state));
		} // else: §9.4 fail closed — no anchors, no evaluation
		for (const auto& entry : ownerKeys) {
			Bytes hash;
			if (!hexToBytes(entry.first, hash) || hash.size() != 16) {
				throw Error("a keyring key is keyed by a 32-hex anchor hash");
			}
			if (entry.second.size() != 32) {
				throw Error("an Ed25519 public key is 32 bytes");
			}
			_keyring.register_single(toRns(hash), toRns(entry.second));
		}
	}

	SharePolicy::SharePolicy(const Bytes& ownerHash, const Bytes& salt, const Bytes& ownerPublicKey)
		: _ownerHash(ownerHash),
		_salt(salt),
		_config(
			Dacar::Set<RNS::Bytes>({ toRns(ownerHash) }),
			toRns(salt)
		),
		_engine(new Dacar::Engine(_config, _state))
	{
		if (ownerHash.size() != 16) {
			throw Error("an owner hash is 16 bytes");
		}
		if (salt.size() != Dacar::SALT_SIZE) {
			throw Error("a namespace salt is 32 bytes");
		}
		if (!ownerPublicKey.empty()) {
			if (ownerPublicKey.size() != 32) {
				throw Error("an Ed25519 public key is 32 bytes");
			}
			_keyring.register_single(toRns(ownerHash), toRns(ownerPublicKey));
		}
	}

	void SharePolicy::applyOperation(const Dacar::Operation& operation) {
		if (!_engine) {
			// §9.4: a receiver with no trust anchors fails closed —
			// every Delta ingest is rejected until provisioned
			throw AuthorizationError("no trust anchors — fail closed");
		}
		if (!_keyring.resolve(operation.issuer()) ||
		    !Dacar::verify_operation(operation, _keyring)) {
			throw AuthorizationError("policy operation signature verification failed");
		}
		_state.apply(operation);
	}

	void SharePolicy::applyPolicy(const std::string& capValue) {
		applyOperation(decodeCap(capValue));
	}

	void SharePolicy::authorize(
		const std::string& cmd,
		const std::string& capValue,
		const Bytes& senderHash,
		const std::string& share
	) {
		const char* relation = requiredRelation(cmd);
		if (relation == nullptr) {
			return;
		}
		authorizeObject(shareObject(share), relation, capValue, senderHash);
	}

	void SharePolicy::authorizeObject(
		const std::string& objectId,
		const std::string& relation,
		const std::string& capValue,
		const Bytes& senderHash
	) {
		if (!_engine) {
			// §9.4: a receiver with no trust anchors fails closed
			throw AuthorizationError("no trust anchors — fail closed");
		}
		Dacar::Operation operation = decodeCap(capValue);
		if (operation.action() != Dacar::Action::GRANT) {
			throw AuthorizationError("cap token is not a GRANT operation");
		}
		if (!Dacar::verify_operation(operation, _keyring)) {
			throw AuthorizationError("cap token signature verification failed");
		}
		_state.apply(operation);
		if (!_engine || !_engine->evaluate(objectId, relation, toRns(senderHash))) {
			throw AuthorizationError(
				"grantee lacks " + relation + " on " + objectId
			);
		}
	}

	void SharePolicy::evaluateObject(
		const std::string& objectId,
		const std::string& relation,
		const std::string& capValue,
		const Bytes& senderHash
	) {
		if (!_engine) {
			// §9.4: a receiver with no trust anchors fails closed
			throw AuthorizationError("no trust anchors — fail closed");
		}
		// the Python twin applies the operation to a throwaway policy —
		// a fresh SharePolicy holds no prior state, so the local CRDT state
		// is intentionally not mutated here either
		Dacar::StateVector scratch;
		Dacar::Engine engine(_config, scratch);
		Dacar::Operation operation = decodeCap(capValue);
		if (operation.action() != Dacar::Action::GRANT) {
			throw AuthorizationError("cap token is not a GRANT operation");
		}
		if (!Dacar::verify_operation(operation, _keyring)) {
			throw AuthorizationError("cap token signature verification failed");
		}
		scratch.apply(operation);
		if (!engine.evaluate(objectId, relation, toRns(senderHash))) {
			throw AuthorizationError(
				"grantee lacks " + relation + " on " + objectId
			);
		}
	}

	// -- ProvisionedCaps -------------------------------------------------------

	ProvisionedCaps::ProvisionedCaps(
		const Bytes& ownerHash,
		const Bytes& salt,
		const Bytes& ownerPublicKey,
		const Bytes& identityHash,
		const std::string& share,
		const std::map<std::string, std::string>& caps
	) : _tokens(caps)
	{
		if (share.empty()) {
			return;
		}
		// fail fast at startup: a share-relation token must actually
		// grant this node's identity on the share, or every job it
		// produces would be rejected by every receiver
		SharePolicy policy(ownerHash, salt, ownerPublicKey);
		for (const std::string& relation : { RELATION_READ, RELATION_WRITE }) {
			auto token = _tokens.find(relation);
			if (token == _tokens.end()) {
				continue;
			}
			try {
				policy.evaluateObject(shareObject(share), relation, token->second, identityHash);
			} catch (const AuthorizationError& exc) {
				throw Error(
					"provisioned " + relation + " cap does not grant this node on " +
					share + ": " + exc.what()
				);
			}
		}
	}

	std::string ProvisionedCaps::mint(
		const std::string& relation, const Bytes&, uint64_t
	) {
		return grant(relation);
	}

	std::string ProvisionedCaps::mintGrant(const std::string&, const std::string& relation, const Bytes&) {
		return grant(relation);
	}

	std::string ProvisionedCaps::mintCommand(const std::string&, const Bytes&) {
		return grant(RELATION_EXECUTE);
	}

	std::string ProvisionedCaps::grant(const std::string& relation) {
		auto token = _tokens.find(relation);
		if (token == _tokens.end()) {
			throw MissingCapError("no provisioned " + relation + " cap for this node");
		}
		return token->second;
	}

	// -- parseCaps ---------------------------------------------------------------

	ParsedCaps parseCaps(const std::vector<std::string>& values) {
		ParsedCaps parsed;
		for (const std::string& value : values) {
			size_t eq = value.find('=');
			if (eq == std::string::npos || eq == 0 || eq + 1 >= value.size()) {
				throw Error("malformed cap provision: " + value);
			}
			std::string label = value.substr(0, eq);
			std::string token = value.substr(eq + 1);
			std::string share;
			std::string relation = label;
			size_t slash = label.find('/');
			if (slash != std::string::npos) {
				share = label.substr(0, slash);
				relation = label.substr(slash + 1);
				if (share.empty()) {
					throw Error("malformed cap provision: " + value);
				}
			}
			if (relation != RELATION_READ && relation != RELATION_WRITE && relation != RELATION_EXECUTE) {
				throw Error("unknown relation in cap provision: '" + relation + "'");
			}
			for (char ch : token) {
				if (std::isspace((unsigned char)ch)) {
					// cap tokens (base64url or hex) never contain whitespace;
					// a spaced value means tokens were pasted together
					throw Error("cap token for '" + label + "' contains whitespace");
				}
			}
			std::map<std::string, std::string>& target =
				share.empty() ? parsed.unlabeled : parsed.labeled[share];
			if (target.count(relation)) {
				throw Error("duplicate cap provision for '" + label + "'");
			}
			target[relation] = token;
		}
		return parsed;
	}

}
