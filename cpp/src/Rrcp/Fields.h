/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Field token encoding for share index lines and delta headers (§6.1, §6.2).
 *
 * Both the index lines ("path=... sha256=...") and the delta headers
 * ("#! rncp-file <len> path=...") are space-delimited key=value token
 * streams. Real-world note vaults have spaces and non-ASCII characters in
 * filenames, so values containing spaces or quotes are double-quoted with
 * backslash escapes ('\\' -> "\\\\", '"' -> "\\\""), and header lines are
 * UTF-8 encoded. Parsers accept both quoted and unquoted tokens, so simple
 * paths keep their historical wire form.
 *
 * Share names (envelope args) stay space-free slugs — they are Dacar
 * object labels, not file paths.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#pragma once

#include <string>
#include <utility>
#include <vector>

namespace Rrcp {

	// Return *value* as a token value, quoted and escaped when needed. The
	// empty string serializes as "".
	std::string quoteValue(const std::string& value);

	/*
	Split a header line into (key, value) pairs, honoring quotes. Throws
	Rrcp::Error on a missing '=', a malformed key, or an unterminated quote.
	*/
	std::vector<std::pair<std::string, std::string>> tokenize(const std::string& line);

	// Serialize (key, value) pairs into a header line body.
	std::string formatFields(const std::vector<std::pair<std::string, std::string>>& pairs);

}
