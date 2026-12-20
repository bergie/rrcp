/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "Provisioning.h"

#include "Bytes.h"

namespace Rrcp {

	std::string anchorsPath(const std::string& spoolRoot) {
		return joinPath(joinPath(spoolRoot, "state"), ANCHORS_FILE);
	}

	std::string saltPath(const std::string& spoolRoot) {
		return joinPath(joinPath(spoolRoot, "state"), SALT_FILE);
	}

	std::optional<std::vector<Bytes>> loadAnchors(FileSystem& fs, const std::string& spoolRoot) {
		std::string path = anchorsPath(spoolRoot);
		if (!fs.isFile(path)) {
			return std::nullopt;
		}
		Bytes raw = fs.readFile(path);
		std::string text(raw.begin(), raw.end());
		std::vector<Bytes> anchors;
		size_t start = 0;
		while (start <= text.size()) {
			size_t end = text.find('\n', start);
			if (end == std::string::npos) {
				end = text.size();
			}
			std::string line = text.substr(start, end - start);
			start = end + 1;
			if (!line.empty()) {
				Bytes hash;
				if (!hexToBytes(line, hash) || hash.size() != 16) {
					throw Error("malformed anchor line in " + path + ": '" + line + "'");
				}
				anchors.push_back(hash);
			}
			if (end == text.size()) {
				break;
			}
		}
		return anchors;
	}

	std::optional<Bytes> loadSalt(FileSystem& fs, const std::string& spoolRoot) {
		std::string path = saltPath(spoolRoot);
		if (!fs.isFile(path)) {
			return std::nullopt;
		}
		Bytes data = fs.readFile(path);
		std::string token(data.begin(), data.end());
		// tolerate a trailing newline
		while (!token.empty() && (token.back() == '\n' || token.back() == '\r' ||
		                          token.back() == ' ' || token.back() == '\t')) {
			token.pop_back();
		}
		Bytes salt;
		if (!hexToBytes(token, salt) || salt.size() != 32) {
			throw Error("malformed salt in " + path);
		}
		return salt;
	}

	void writeAnchors(FileSystem& fs, const std::string& spoolRoot, const std::vector<Bytes>& hashes) {
		std::string out;
		for (const Bytes& value : hashes) {
			if (value.size() != 16) {
				throw Error("an anchor hash is 16 bytes");
			}
			out += bytesToHex(value) + "\n";
		}
		fs.mkdirs(joinPath(spoolRoot, "state"));
		fs.writeFile(anchorsPath(spoolRoot), Bytes(out.begin(), out.end()));
	}

	void writeSalt(FileSystem& fs, const std::string& spoolRoot, const Bytes& salt) {
		if (salt.size() != 32) {
			throw Error("a namespace salt is 32 bytes");
		}
		std::string out = bytesToHex(salt) + "\n";
		fs.mkdirs(joinPath(spoolRoot, "state"));
		fs.writeFile(saltPath(spoolRoot), Bytes(out.begin(), out.end()));
	}

	SharePolicy policyFromSpool(
		FileSystem& fs,
		const std::string& spoolRoot,
		const Bytes& ownerHash,
		const Bytes& salt,
		const std::map<std::string, Bytes>& ownerKeys,
		const Bytes& identityHash
	) {
		std::optional<std::vector<Bytes>> fileAnchors = loadAnchors(fs, spoolRoot);
		std::optional<Bytes> fileSalt = loadSalt(fs, spoolRoot);
		Bytes effectiveSalt = fileSalt.has_value() ? *fileSalt : salt;
		std::vector<Bytes> anchors;
		if (fileAnchors.has_value()) {
			anchors = *fileAnchors;
		} else if (!ownerHash.empty()) {
			anchors.push_back(ownerHash);
		} else if (!identityHash.empty()) {
			anchors.push_back(identityHash);
		}
		return SharePolicy(anchors, effectiveSalt, ownerKeys);
	}

}
