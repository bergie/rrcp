/*
 * RRCP C++ port — shared Unity test helpers.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#pragma once

#include "Rrcp.h"

#include <stdlib.h>
#include <unistd.h>

#include <cstdio>

// Unity has no exception assertion; provide one for the port's
// validation-contract tests.
#define TEST_ASSERT_THROW_RRCP(expr)                                     \
	do {                                                                 \
		bool rrcp_threw_ = false;                                        \
		try {                                                            \
			(void)(expr);                                                \
		} catch (const Rrcp::Error&) {                                   \
			rrcp_threw_ = true;                                          \
		} catch (...) {                                                  \
		}                                                                \
		TEST_ASSERT_TRUE_MESSAGE(rrcp_threw_, #expr " did not throw");   \
	} while (0)

namespace RrcpTest {

	// Read a parity fixture from the generated fixtures directory
	// (python/scripts/generate_fixtures.py output, committed to the repo).
	inline Rrcp::Bytes readFixture(const char* name) {
		std::vector<std::string> candidates;
#ifdef RRCP_FIXTURE_DIR
		candidates.push_back(std::string(RRCP_FIXTURE_DIR) + "/" + name);
#else
		// CMake passes RRCP_FIXTURE_DIR; the PlatformIO native runner just
		// executes the binary from the project root.
		candidates.push_back(std::string("test/fixtures/") + name);
		candidates.push_back(std::string("../test/fixtures/") + name);
#endif
		Rrcp::PosixFs fs;
		for (const std::string& path : candidates) {
			if (fs.isFile(path)) {
				return fs.readFile(path);
			}
		}
		throw Rrcp::Error(std::string("fixture not found: ") + name);
	}

	// Bytes from a (possibly UTF-8) string literal.
	inline Rrcp::Bytes bytesOf(const std::string& text) {
		return Rrcp::Bytes(text.begin(), text.end());
	}

	// Bytes from a lowercase (or uppercase) hex string; aborts the test on
	// malformed input.
	inline Rrcp::Bytes hexBytes(const std::string& hex) {
		Rrcp::Bytes out;
		TEST_ASSERT_TRUE_MESSAGE(Rrcp::hexToBytes(hex, out), "malformed hex literal");
		return out;
	}

	// The standard 16-byte deterministic test peer (bytes(range(3, 19))).
	inline Rrcp::Bytes peerBytes() {
		Rrcp::Bytes out;
		for (int i = 3; i < 19; i++) {
			out.push_back((uint8_t)i);
		}
		return out;
	}

	// Build a valid minimal envelope field set with the given overrides.
	inline std::map<std::string, std::string> baseFields() {
		return {
			{"v", "1"},
			{"id", "019a4f12"},
			{"grade", "G"},
			{"src", "4d12e890aabbccdd1122334455667788"},
			{"dst", "8f3a1c9b2e4d7011aabbccddeeff0011"},
			{"created", "1795679520"},
			{"ttl", "3628800"},
			{"cmd", "sync-delta"},
			{"cap", "dGVzdA"},
		};
	}

	// The parent directory of *path* ("" when there is no slash).
	inline std::string parentOf(const std::string& path) {
		size_t slash = path.find_last_of('/');
		if (slash == std::string::npos) {
			return ".";
		}
		return path.substr(0, slash);
	}

	// A temporary directory for spool tests, removed on destruction.
	class TempDir {
		public:
			TempDir() {
				char pattern[] = "/tmp/rrcp-test-XXXXXX";
				const char* made = mkdtemp(pattern);
				TEST_ASSERT_NOT_NULL_MESSAGE(made, "mkdtemp failed");
				_path = made;
			}
			~TempDir() {
				removeTree(_path);
			}
			const std::string& path() const { return _path; }

		private:
			static void removeTree(const std::string& dir) {
				Rrcp::PosixFs fs;
				std::vector<std::string> names;
				try {
					names = fs.listDir(dir);
				} catch (...) {
					return;
				}
				for (const std::string& name : names) {
					std::string child = Rrcp::joinPath(dir, name);
					if (fs.isFile(child)) {
						fs.remove(child);
					} else {
						removeTree(child);
					}
				}
				::rmdir(dir.c_str());
			}

			std::string _path;
	};

}
