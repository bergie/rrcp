/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * POSIX filesystem adapter. Serves native macOS/Linux targets directly,
 * and ESP32-S3 targets compiled against ESP-IDF's VFS (LittleFS/FATFS),
 * which implements the same POSIX subset this adapter uses — no second
 * spool implementation is needed across the two platforms (work doc #3).
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#pragma once

#include "Fs.h"

namespace Rrcp {

	class PosixFs : public FileSystem {
		public:
			void mkdirs(const std::string& path) override;
			bool exists(const std::string& path) override;
			bool isFile(const std::string& path) override;
			bool isDir(const std::string& path) override;
			void writeFile(const std::string& path, const Bytes& data) override;
			Bytes readFile(const std::string& path) override;
			void appendFile(const std::string& path, const Bytes& data) override;
			void rename(const std::string& from, const std::string& to) override;
			void remove(const std::string& path) override;
			time_t mtime(const std::string& path) override;

			size_t fileSize(const std::string& path) override;
			std::vector<std::string> listDir(const std::string& path) override;
			void fsyncDir(const std::string& path) override;
			bool isSymlink(const std::string& path) override;
	};

}
