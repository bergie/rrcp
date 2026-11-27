// Dacar-backed capability enforcement — SPEC.md §3.1 `cap` and §5.
//
// Canonical implementation: python/rrcp/auth.py. Sync shares are Dacar
// objects named `rrcp:sync:<share>` with `read` and `write` relations;
// the envelope `cap` header carries the base64url msgpack transport
// payload of a signed GRANT operation for exactly the relation the
// command requires. Receivers verify offline against a keyring pinned
// to the share owner's key, apply verified operations into replicated
// CRDT state, and evaluate the grant chain — revocations beat replayed
// grants via LWW.
//
// Every Web Crypto hashing step in the Dacar JS port is asynchronous,
// so `mint`, `revoke`, `authorize`, and `applyPolicy` are async here.

import {
  Action,
  Clock,
  Config,
  Engine,
  Keyring,
  NamespaceHasher,
  Operation,
  SALT_SIZE,
  StateVector,
  Tuple,
  verifyOperation,
} from '@reticulum/dacar'

/** Prefix of the Dacar object label for every synced share (§3.1). */
export const SYNC_OBJECT_PREFIX = 'rrcp:sync'

/** Relation for pulling files from a share (§6.2 `sync-pull`). */
export const RELATION_READ = 'read'

/** Relation for pushing manifests and deltas into a share (§6.2). */
export const RELATION_WRITE = 'write'

/** Relation each share-scoped `cmd` requires (SPEC.md §5 scope examples). */
const RELATION_BY_CMD = {
  'sync-manifest': RELATION_WRITE,
  'sync-delta': RELATION_WRITE,
  'sync-pull': RELATION_READ,
}

/** A job's `cap` token is missing, malformed, or does not authorize it. */
export class AuthorizationError extends Error {}

/**
 * @param {string} share
 * @returns {string} e.g. `rrcp:sync:notes`
 */
export function shareObject(share) {
  return `${SYNC_OBJECT_PREFIX}:${share}`
}

/**
 * @param {string} cmd
 * @returns {string|null} the share relation, or null when not share-scoped
 */
export function requiredRelation(cmd) {
  return RELATION_BY_CMD[cmd] || null
}

/**
 * @param {Uint8Array} bytes
 * @returns {string}
 */
function bytesToBase64Url(bytes) {
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary)
}

/**
 * @param {string} value
 * @returns {Uint8Array}
 */
function base64UrlToBytes(value) {
  const b64 = value.replace(/-/g, '+').replace(/_/g, '/')
  const binary = atob(b64)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i)
  return bytes
}

/**
 * Return the base64url `cap` header value for a signed operation.
 *
 * @param {import('@reticulum/dacar').Operation} operation
 * @returns {string}
 */
export function encodeCap(operation) {
  return bytesToBase64Url(operation.toPayload())
}

/**
 * Unpack a base64url `cap` header value back into an Operation.
 *
 * @param {string} value
 * @returns {import('@reticulum/dacar').Operation}
 */
export function decodeCap(value) {
  if (!value) {
    throw new AuthorizationError('missing cap token')
  }
  let payload
  try {
    payload = base64UrlToBytes(value)
  } catch {
    throw new AuthorizationError('malformed cap token encoding')
  }
  try {
    return Operation.fromPayload(payload)
  } catch {
    throw new AuthorizationError('malformed cap token payload')
  }
}


/**
 * Issues capability grants for a share on behalf of its owner. The
 * authority holds the owner's `@reticulum/core` Identity and the
 * namespace salt; both are distributed to receivers out-of-band.
 */
export class ShareAuthority {
  /**
   * @param {string} share
   * @param {import('@reticulum/core').Identity} ownerIdentity
   * @param {Uint8Array} ownerHash 16-byte identity hash
   * @param {Uint8Array} [salt]
   * @param {{ now(): bigint }} [clock]
   */
  constructor(share, ownerIdentity, ownerHash, salt, clock) {
    this.share = share
    this.objectId = shareObject(share)
    this.ownerIdentity = ownerIdentity
    this.ownerHash = ownerHash
    this.salt = salt ? new Uint8Array(salt) : new Uint8Array(SALT_SIZE)
    this.hasher = new NamespaceHasher(this.salt)
    this.clock = clock || new Clock()
  }

  /**
   * Mint a signed GRANT operation for `relation`, base64url-encoded.
   *
   * @param {string} relation
   * @param {Uint8Array} granteeHash
   * @returns {Promise<string>}
   */
  async mint(relation, granteeHash) {
    return this._issue(relation, granteeHash, Action.GRANT)
  }

  /**
   * Mint a signed REVOKE operation, base64url-encoded.
   *
   * @param {string} relation
   * @param {Uint8Array} granteeHash
   * @returns {Promise<string>}
   */
  async revoke(relation, granteeHash) {
    return this._issue(relation, granteeHash, Action.REVOKE)
  }

  async _issue(relation, granteeHash, action) {
    const tuple = await Tuple.fromPlaintext({
      objectId: this.objectId,
      relation,
      grantee: granteeHash,
      issuer: this.ownerHash,
      hasher: this.hasher,
    })
    const operation = new Operation({ tuple, action, hlc: this.clock.now() })
    const signed = await operation.sign(this.ownerIdentity)
    return encodeCap(signed)
  }
}

/**
 * Receiver-side replicated policy for shares under one namespace salt.
 * Verified capability operations are applied into the local CRDT state
 * before evaluation, so grants issued while this node was offline still
 * authorize.
 */
export class SharePolicy {
  /**
   * @param {Uint8Array} ownerHash
   * @param {Uint8Array} [salt]
   * @param {Uint8Array} [ownerPublicKey] 64-byte public key for the keyring
   */
  constructor(ownerHash, salt, ownerPublicKey) {
    this.ownerHash = ownerHash
    this.salt = salt ? new Uint8Array(salt) : new Uint8Array(SALT_SIZE)
    this.state = new StateVector()
    this.keyring = new Keyring()
    if (ownerPublicKey) {
      this.keyring.registerSingle(ownerHash, ownerPublicKey)
    }
    this.engine = new Engine(
      new Config({ rootTrustAnchors: [ownerHash], primarySalt: this.salt }),
      this.state,
    )
  }

  /**
   * Verify and apply a policy update (e.g. a REVOKE) into local state.
   * Policy updates travel over any channel — synced Dacar state, a
   * grade-0 admin envelope, or sneakernet — never as a job capability.
   *
   * @param {string} capValue
   */
  async applyPolicy(capValue) {
    const operation = decodeCap(capValue)
    if (!(await verifyOperation(operation, this.keyring))) {
      throw new AuthorizationError('policy token signature verification failed')
    }
    this.state.apply(operation)
  }

  /**
   * Authorize `cmd` from `senderHash` into `share`.
   *
   * @param {string} cmd
   * @param {string} capValue
   * @param {Uint8Array} senderHash
   * @param {string} share
   */
  async authorize(cmd, capValue, senderHash, share) {
    const relation = requiredRelation(cmd)
    if (relation === null) return
    const operation = decodeCap(capValue)
    if (operation.action !== Action.GRANT) {
      throw new AuthorizationError('cap token is not a GRANT operation')
    }
    if (!(await verifyOperation(operation, this.keyring))) {
      throw new AuthorizationError('cap token signature verification failed')
    }
    this.state.apply(operation)
    if (!(await this.engine.evaluate(shareObject(share), relation, senderHash))) {
      throw new AuthorizationError(
        `${Array.from(senderHash)
          .map((b) => b.toString(16).padStart(2, '0'))
          .join('')} lacks ${relation} on ${shareObject(share)}`,
      )
    }
  }
}
