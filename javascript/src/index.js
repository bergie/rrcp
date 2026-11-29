// JavaScript implementation of the Reticulum-to-Reticulum Copy (RRCP)
// protocol.
//
// Reference implementation of SPEC.md; the Python package is canonical and
// this port must stay interoperable with it.

export {
  AuthorizationError,
  authorizationTarget,
  CMD_OBJECT_PREFIX,
  decodeCap,
  encodeCap,
  INFRASTRUCTURE_COMMANDS,
  ownerHashFromPublicKey,
  parseCaps,
  ProvisionedCaps,
  RELATION_EXECUTE,
  RELATION_READ,
  RELATION_WRITE,
  requiredRelation,
  ShareAuthority,
  SharePolicy,
  SYNC_OBJECT_PREFIX,
  shareObject,
} from "./auth.js";
export {
  ArgumentError,
  Dispatcher,
  parseArgs,
  Receipt,
  UnknownCommandError,
} from "./dispatcher.js";
export {
  buildRecord,
  buildReport,
  ccsPayload,
  emitAcknowledgements,
  INFRASTRUCTURE_CAP,
  parseCcs,
  RECORD_TTL,
  reportPayload,
} from "./custody.js";
export {
  Envelope,
  EnvelopeError,
  FIELD_ORDER,
  KNOWN_FLAGS,
  MAX_ENVELOPE_BYTES,
  PROTOCOL_VERSION,
  parse,
  REQUIRED_FIELDS,
} from "./envelope.js";
export { nodeFs } from "./fs/node.js";
export {
  buildHandlers,
  DEFAULT_TTL,
  ShareMount,
} from "./handlers.js";
export {
  gradeKey,
  isEligible,
  isValidGrade,
  STANDARD_GRADES,
} from "./grades.js";
export { sha256Hex } from "./sha256.js";
export {
  Exchange,
  inDir,
  ledgerDir,
  LoadResult,
  stagingDir,
  UnloadResult,
} from "./sneakernet.js";
export { SEEN_HORIZON_SECONDS, Spool, SpoolError } from "./spool.js";
