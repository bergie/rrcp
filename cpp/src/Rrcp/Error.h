/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Licensed under the EUPL-1.2 (see repository root).
 */

#pragma once

#include <stdexcept>

#include <string>

namespace Rrcp {

	/*
	Base error for all RRCP protocol violations: malformed envelopes (§3),
	spool failures (§2), share index and delta stream errors (§6.1, §6.2).
	Mirrors the Python EnvelopeError/SpoolError/ShareIndexError/DeltaError
	family as a single exception type carrying the Python error text.
	*/
	class Error : public std::runtime_error {
		public:
			explicit Error(const std::string& message) : std::runtime_error(message) {}
	};

	/*
	A job's ``cap`` token is missing, malformed, or does not authorize it
	(§3.1, §5) — the Python AuthorizationError.
	*/
	class AuthorizationError : public Error {
		public:
			explicit AuthorizationError(const std::string& message) : Error(message) {}
	};

}
