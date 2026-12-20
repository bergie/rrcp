/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Filesystem seam — the C++ counterpart of the JavaScript src/fs/ adapter
 * contract (work doc #3, "Filesystem strategy").
 *
 * The spool (§2), share index persistence, and delta application (§6.2) sit
 * behind this narrow interface covering exactly the operations those layers
 * need. Two adapters ship at this scope:
 *
 *   - PosixFs: loose files on macOS/Linux, and the *same* adapter compiled
 *     against ESP-IDF's VFS (LittleFS/FATFS) on ESP32-S3, where
 *     open/read/write/rename/unlink/opendir/mkdir/stat all exist.
 *   - (future) a store-backed adapter for OS-less targets such as nRF52,
 *     with spool directories modeled as key prefixes.
 *
 * All operations throw Rrcp::Error on failure; no method returns partial
 * results. Atomic rename() is the crash-safety primitive for §2 state
 * transitions. fsyncFile()/fsyncDir() are no-op-safe where a platform
 * cannot flush (they degrade to sync-as-you-go durability).
 *
 * Symlink-aware lstat/realpath are optional (§8 containment): platforms
 * without symlinks (ESP32 VFS) report false/unchanged, mirroring the JS
 * adapter where browsers omit them.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#pragma once

#include <ctime>

#include <string>

#include "Bytes.h"

namespace Rrcp {

	class FileSystem {
		public:
			virtual ~FileSystem() = default;

			// Create a directory (and any missing parents). No-op when it
			// already exists.
			virtual void mkdirs(const std::string& path) = 0;

			// True when a directory entry of any kind exists at *path*.
			virtual bool exists(const std::string& path) = 0;

			// True when *path* exists and is a regular file.
			virtual bool isFile(const std::string& path) = 0;

			// True when *path* exists and is a directory.
			virtual bool isDir(const std::string& path) = 0;

			// Write (truncate) a file and flush it to stable storage.
			virtual void writeFile(const std::string& path, const Bytes& data) = 0;

			// Read a file's full contents. Throws when *path* is missing.
			virtual Bytes readFile(const std::string& path) = 0;

			// Create or append to a file and flush.
			virtual void appendFile(const std::string& path, const Bytes& data) = 0;

			// Atomic same-filesystem rename (the §2 state-transition move).
			virtual void rename(const std::string& from, const std::string& to) = 0;

			// Remove a regular file. Throws when *path* is missing.
			virtual void remove(const std::string& path) = 0;

			// Last modification time of a regular file.
			virtual time_t mtime(const std::string& path) = 0;

			// Size in bytes of a regular file.
			virtual size_t fileSize(const std::string& path) = 0;

			// Entry names of a directory, unsorted. Throws when missing.
			virtual std::vector<std::string> listDir(const std::string& path) = 0;

			// Flush a file's directory entry to stable storage. Best effort.
			virtual void fsyncDir(const std::string& path) = 0;

			// True when *path* is a symlink (§8 containment). Platforms
			// without symlinks always return false.
			virtual bool isSymlink(const std::string& path) {
				(void)path;
				return false;
			}
	};

	// Join path components with '/'. Empty components are skipped, and the
	// result never double-slashes.
	std::string joinPath(const std::string& base, const std::string& leaf);

}
