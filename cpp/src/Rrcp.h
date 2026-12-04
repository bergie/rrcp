/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Umbrella header for the phase-1 core: priority grades (§2.1, §2.2),
 * envelope wire codec (§3), crash-safe spool (§2, §4.2, §5), share index
 * and version vectors (§6.1), and the sync-delta codec (§6.2) — all behind
 * the FileSystem seam (work doc #3). Dacar-backed dispatch (§5) and the
 * microReticulum transport CLA (§4.1) layer on top in later phases.
 *
 * Dedicated to the public domain (CC0 1.0).
 */

#pragma once

#include "Rrcp/Bytes.h"
#include "Rrcp/Error.h"
#include "Rrcp/Sha256.h"
#include "Rrcp/Grades.h"
#include "Rrcp/Fields.h"
#include "Rrcp/Envelope.h"
#include "Rrcp/Fs.h"
#include "Rrcp/PosixFs.h"
#include "Rrcp/Spool.h"
#include "Rrcp/Sync/Index.h"
#include "Rrcp/Sync/Delta.h"
