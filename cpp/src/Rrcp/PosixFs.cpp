/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#include "PosixFs.h"

#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>

#include "Error.h"

// ESP-IDF's VFS (LittleFS/FATFS) has no symlink primitive: compile the
// lstat-based checks out and treat everything as a regular file (§8
// containment is enforced at the string level regardless).
#if defined(ESP_PLATFORM) || defined(RRCP_NO_SYMLINKS)
	#define RRCP_NO_SYMLINKS 1
#endif

namespace Rrcp {

	std::string joinPath(const std::string& base, const std::string& leaf) {
		if (base.empty()) {
			return leaf;
		}
		if (leaf.empty()) {
			return base;
		}
		if (base.back() == '/') {
			return base + leaf;
		}
		return base + "/" + leaf;
	}

	namespace {

		std::string errnoMessage(const std::string& what, const std::string& path) {
			return what + " " + path + ": " + std::string(strerror(errno));
		}

		void flushFile(int fd, const std::string& path) {
			if (fsync(fd) != 0 && errno != EINVAL && errno != ENOTSUP && errno != EROFS) {
				close(fd);
				throw Error(errnoMessage("fsync", path));
			}
		}

		void openAndWrite(const std::string& path, const Bytes& data, bool append) {
			int flags = O_WRONLY | O_CREAT | (append ? O_APPEND : O_TRUNC);
			int fd = open(path.c_str(), flags, 0644);
			if (fd < 0) {
				throw Error(errnoMessage("open", path));
			}
			size_t written = 0;
			while (written < data.size()) {
				ssize_t n = write(fd, data.data() + written, data.size() - written);
				if (n < 0) {
					if (errno == EINTR) {
						continue;
					}
					close(fd);
					throw Error(errnoMessage("write", path));
				}
				written += (size_t)n;
			}
			flushFile(fd, path);
			if (close(fd) != 0) {
				throw Error(errnoMessage("close", path));
			}
		}

	}

	void PosixFs::mkdirs(const std::string& path) {
		std::string built;
		size_t start = 0;
		if (!path.empty() && path[0] == '/') {
			built = "/";
			start = 1;
		}
		while (start <= path.size()) {
			size_t slash = path.find('/', start);
			std::string part = slash == std::string::npos
				? path.substr(start)
				: path.substr(start, slash - start);
			if (slash == std::string::npos) {
				start = path.size() + 1;
			} else {
				start = slash + 1;
			}
			if (part.empty()) {
				continue;
			}
			built = joinPath(built, part);
			if (mkdir(built.c_str(), 0755) != 0 && errno != EEXIST) {
				throw Error(errnoMessage("mkdir", built));
			}
		}
		struct stat info;
		if (stat(path.c_str(), &info) != 0 || !S_ISDIR(info.st_mode)) {
			throw Error("mkdir " + path + ": not a directory");
		}
	}

	bool PosixFs::exists(const std::string& path) {
		struct stat info;
#if RRCP_NO_SYMLINKS
		return stat(path.c_str(), &info) == 0;
#else
		return lstat(path.c_str(), &info) == 0;
#endif
	}

	bool PosixFs::isFile(const std::string& path) {
		struct stat info;
		if (stat(path.c_str(), &info) != 0) {
			return false;
		}
		return S_ISREG(info.st_mode);
	}

	bool PosixFs::isDir(const std::string& path) {
		struct stat info;
		if (stat(path.c_str(), &info) != 0) {
			return false;
		}
		return S_ISDIR(info.st_mode);
	}

	void PosixFs::writeFile(const std::string& path, const Bytes& data) {
		openAndWrite(path, data, false);
	}

	Bytes PosixFs::readFile(const std::string& path) {
		int fd = open(path.c_str(), O_RDONLY);
		if (fd < 0) {
			throw Error(errnoMessage("open", path));
		}
		Bytes data;
		uint8_t chunk[8192];
		while (true) {
			ssize_t n = read(fd, chunk, sizeof(chunk));
			if (n < 0) {
				if (errno == EINTR) {
					continue;
				}
				close(fd);
				throw Error(errnoMessage("read", path));
			}
			if (n == 0) {
				break;
			}
			data.insert(data.end(), chunk, chunk + n);
		}
		close(fd);
		return data;
	}

	void PosixFs::appendFile(const std::string& path, const Bytes& data) {
		openAndWrite(path, data, true);
	}

	void PosixFs::rename(const std::string& from, const std::string& to) {
		if (::rename(from.c_str(), to.c_str()) != 0) {
			throw Error(errnoMessage("rename", from + " -> " + to));
		}
	}

	void PosixFs::remove(const std::string& path) {
		if (unlink(path.c_str()) != 0) {
			throw Error(errnoMessage("unlink", path));
		}
	}

	time_t PosixFs::mtime(const std::string& path) {
		struct stat info;
		if (stat(path.c_str(), &info) != 0) {
			throw Error(errnoMessage("stat", path));
		}
		return info.st_mtime;
	}

	size_t PosixFs::fileSize(const std::string& path) {
		struct stat info;
		if (stat(path.c_str(), &info) != 0) {
			throw Error(errnoMessage("stat", path));
		}
		return size_t(info.st_size);
	}

	std::vector<std::string> PosixFs::listDir(const std::string& path) {
		DIR* dir = opendir(path.c_str());
		if (dir == nullptr) {
			throw Error(errnoMessage("opendir", path));
		}
		std::vector<std::string> names;
		struct dirent* entry;
		while ((entry = readdir(dir)) != nullptr) {
			std::string name(entry->d_name);
			if (name == "." || name == "..") {
				continue;
			}
			names.push_back(name);
		}
		closedir(dir);
		return names;
	}

	void PosixFs::fsyncDir(const std::string& path) {
		int fd = open(path.c_str(), O_RDONLY);
		if (fd < 0) {
			return;
		}
		fsync(fd);
		close(fd);
	}

	bool PosixFs::isSymlink(const std::string& path) {
#if RRCP_NO_SYMLINKS
		(void)path;
		return false;
#else
		struct stat info;
		if (lstat(path.c_str(), &info) != 0) {
			return false;
		}
		return S_ISLNK(info.st_mode);
#endif
	}

}
