/*
 * RRCP — Reticulum-to-Reticulum Copy. Reference C++ implementation.
 *
 * Umbrella header: priority grades (§2.1, §2.2), envelope wire codec (§3),
 * crash-safe spool (§2, §4.2, §5), share index and version vectors (§6.1),
 * the sync-delta codec (§6.2), Dacar-backed capability enforcement (§3.1,
 * §5), the execution dispatcher (§5), and hop-by-hop custody
 * acknowledgements (§4.2) — all behind the FileSystem seam (work doc #3).
 * The microReticulum transport CLA (§4.1) layers on top in a later phase.
 *
 * Licensed under the EUPL-1.2 (see repository root).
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
#include "Rrcp/Sync/Scanner.h"
#include "Rrcp/Sync/Engine.h"
#include "Rrcp/Content.h"
#include "Rrcp/Handlers.h"
#include "Rrcp/Provisioning.h"
#include "Rrcp/Sneakernet.h"
#include "Rrcp/Transport.h"
#include "Rrcp/Base64.h"
#include "Rrcp/Auth.h"
#include "Rrcp/Dispatcher.h"
#include "Rrcp/Custody.h"
