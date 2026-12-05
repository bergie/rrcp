/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Dedicated to the public domain (CC0 1.0).
 */

#include "Auth.h"

#include <set>

#include "Base64.h"
#include "Bytes.h"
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

	SharePolicy::SharePolicy(const Bytes& ownerHash, const Bytes& salt, const Bytes& ownerPublicKey)
		: _ownerHash(ownerHash),
		_salt(salt),
		_config(
			Dacar::Set<RNS::Bytes>({ toRns(ownerHash) }),
			toRns(salt)
		),
		_engine(_config, _state)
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

	void SharePolicy::applyPolicy(const std::string& capValue) {
		Dacar::Operation operation = decodeCap(capValue);
		if (!_keyring.resolve(operation.issuer()) ||
		    !Dacar::verify_operation(operation, _keyring)) {
			throw AuthorizationError("policy token signature verification failed");
		}
		_state.apply(operation);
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
		Dacar::Operation operation = decodeCap(capValue);
		if (operation.action() != Dacar::Action::GRANT) {
			throw AuthorizationError("cap token is not a GRANT operation");
		}
		if (!Dacar::verify_operation(operation, _keyring)) {
			throw AuthorizationError("cap token signature verification failed");
		}
		_state.apply(operation);
		if (!_engine.evaluate(objectId, relation, toRns(senderHash))) {
			throw AuthorizationError(
				"grantee lacks " + relation + " on " + objectId
			);
		}
	}

}
