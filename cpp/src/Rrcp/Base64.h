/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * base64url (RFC 4648 §5, with '=' padding) — the §3.1 ``cap`` token
 * encoding. SPEC.md allows "base64url-or-hex" tokens; the hex form is
 * handled by decodeCap directly.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#pragma once

#include <string>

#include "Bytes.h"

namespace Rrcp {

	std::string base64urlEncode(const Bytes& data);

	// Decodes base64url; throws Rrcp::Error on any character outside the
	// alphabet (after stripping '=' padding). Returns {} for an empty
	// input.
	Bytes base64urlDecode(const std::string& text);

}
