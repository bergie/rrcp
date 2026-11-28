// JavaScript implementation of the Reticulum-to-Reticulum Copy (RRCP)
// protocol.
//
// Reference implementation of SPEC.md; the Python package is canonical and
// this port must stay interoperable with it.

export { STANDARD_GRADES, isValidGrade, gradeKey, isEligible } from './grades.js'
export {
  PROTOCOL_VERSION,
  FIELD_ORDER,
  REQUIRED_FIELDS,
  KNOWN_FLAGS,
  Envelope,
  EnvelopeError,
  parse,
} from './envelope.js'
export { Spool, SpoolError } from './spool.js'
export { sha256Hex } from './sha256.js'
export { nodeFs } from './fs/node.js'
export {
  SYNC_OBJECT_PREFIX,
  CMD_OBJECT_PREFIX,
  INFRASTRUCTURE_COMMANDS,
  RELATION_READ,
  RELATION_WRITE,
  RELATION_EXECUTE,
  AuthorizationError,
  ShareAuthority,
  SharePolicy,
  authorizationTarget,
  decodeCap,
  encodeCap,
  requiredRelation,
  shareObject,
} from './auth.js'
export { Dispatcher, Receipt, ArgumentError, UnknownCommandError, parseArgs } from './dispatcher.js'
