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
  ProvisionedCaps,
  parseCaps,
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
  ACCEPTED_TITLES,
  buildLxmHandler,
  sealPolicyPayload,
} from "./commands/lxm.js";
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
  ArgumentError,
  CommandRejected,
  Dispatcher,
  parseArgs,
  Receipt,
  UnknownCommandError,
} from "./dispatcher.js";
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
  gradeKey,
  isEligible,
  isValidGrade,
  STANDARD_GRADES,
} from "./grades.js";
export {
  buildHandlers,
  DEFAULT_TTL,
  ShareMount,
} from "./handlers.js";
export {
  DELIVERY_FULL_NAME,
  deliveryDestinationHash,
  MIN_PACKET_LENGTH,
  PaperError,
  parsePayload,
  seal,
  sealUri,
  TITLE_DACAR_BATCH,
  TITLE_DACAR_DELTA,
  UnsealedPaper,
  unseal,
} from "./paper.js";
export { sha256Hex } from "./sha256.js";
export {
  Exchange,
  inDir,
  LoadResult,
  ledgerDir,
  stagingDir,
  UnloadResult,
} from "./sneakernet.js";
export { SEEN_HORIZON_SECONDS, Spool, SpoolError } from "./spool.js";
export {
  ANCHORS_FILE,
  SALT_FILE,
  ProvisioningError,
  anchorsPath,
  loadAnchors,
  loadSalt,
  policyFromSpool,
  saltPath,
  writeAnchors,
  writeSalt,
} from "./provisioning.js";
