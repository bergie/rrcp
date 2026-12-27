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
} from "@reticulum/dacar";
import { kindCollection } from "./content.js";
import { sha256Hex } from "./sha256.js";

/** Prefix of the Dacar object label for remote-execution commands. */
export const CMD_OBJECT_PREFIX = "rrcp:cmd";

/** Prefix of the Dacar object label for every synced share (§3.1). */
export const SYNC_OBJECT_PREFIX = "rrcp:sync";

/** Relation for pulling files from a share (§6.2 `sync-pull`). */
export const RELATION_READ = "read";

/** Relation for pushing manifests and deltas into a share (§6.2). */
export const RELATION_WRITE = "write";

/** Relation each share-scoped `cmd` requires (SPEC.md §5 scope examples). */
const RELATION_BY_CMD = {
  "sync-manifest": RELATION_WRITE,
  "sync-delta": RELATION_WRITE,
  "sync-pull": RELATION_READ,
};

/** Relation for invoking a remote-execution command. */
export const RELATION_EXECUTE = "execute";

/** Administrative records that ride the protocol itself. */
export const INFRASTRUCTURE_COMMANDS = new Set(["rrcp-ccs", "rrcp-report"]);

/**
 * Return `[objectId, relation]` `cmd` must be authorized for, or null for
 * infrastructure records. Sync verbs authorize against
 * `rrcp:sync:<share>`; other user commands against `rrcp:cmd:<cmd>` with
 * `execute`. Throws when a sync verb carries no `share` arg.
 *
 * @param {string} cmd
 * @param {Record<string, string>|null|undefined} args
 * @returns {Array<string>|null}
 */
export function authorizationTarget(cmd, args) {
  if (INFRASTRUCTURE_COMMANDS.has(cmd)) return null;
  if (cmd === "content-sync") {
    return [`rrcp:content:${contentCollection(args)}`, RELATION_WRITE];
  }
  if (cmd === "content-pull") {
    return [`rrcp:content:${contentCollection(args)}`, RELATION_READ];
  }
  if (cmd === "content-fetch") {
    return [`rrcp:content:${contentCollection(args)}`, RELATION_EXECUTE];
  }
  const relation = RELATION_BY_CMD[cmd];
  if (relation !== undefined) {
    const share = args?.share;
    if (!share) throw new Error("missing share arg");
    return [shareObject(share), relation];
  }
  return [`${CMD_OBJECT_PREFIX}:${cmd}`, RELATION_EXECUTE];
}

/**
 * The content collection a content-* command's arguments name. An
 * explicit `collection=` arg wins, then the slot naming convention,
 * then a content-fetch `kind` mapping, else `feeds`. Mirrors
 * python/rrcp/auth.py `content_collection`.
 *
 * @param {Record<string, string>|null|undefined} args
 * @returns {string}
 */
export function contentCollection(args) {
  const resolved = args ?? {};
  if (resolved.collection) return resolved.collection;
  const slot = resolved.slot ?? "";
  if (slot.startsWith("feed-")) return "feeds";
  if (slot === "weather" || slot.startsWith("tides-")) return "weather";
  return kindCollection(resolved.kind) ?? "feeds";
}

/** A mount lacks the provisioned cap token a mint asked for. */
export class MissingCapError extends Error {}

/** A job's `cap` token is missing, malformed, or does not authorize it. */
export class AuthorizationError extends Error {}

/**
 * @param {string} share
 * @returns {string} e.g. `rrcp:sync:notes`
 */
export function shareObject(share) {
  return `${SYNC_OBJECT_PREFIX}:${share}`;
}

/**
 * @param {string} cmd
 * @returns {string|null} the share relation, or null when not share-scoped
 */
export function requiredRelation(cmd) {
  return RELATION_BY_CMD[cmd] || null;
}

/**
 * @param {Uint8Array} bytes
 * @returns {string}
 */
function bytesToBase64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

/**
 * @param {string} value
 * @returns {Uint8Array}
 */
function base64UrlToBytes(value) {
  const b64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

/**
 * @param {string} hex
 * @returns {Uint8Array}
 */
function hexToBytes(hex) {
  if (!/^[0-9a-fA-F]*$/.test(hex) || hex.length % 2 !== 0) {
    throw new Error("malformed hex");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Return the base64url `cap` header value for a signed operation.
 *
 * @param {import('@reticulum/dacar').Operation} operation
 * @returns {string}
 */
export function encodeCap(operation) {
  return bytesToBase64Url(operation.toPayload());
}

/**
 * Unpack a `cap` header value back into an Operation. SPEC.md §3.1
 * allows `base64url-or-hex` tokens; hex is what the dacar CLI's `grant
 * --no-apply -o` emits, so its grants can ride RRCP jobs unmodified.
 * Whitespace around the token is tolerated.
 *
 * @param {string} value
 * @returns {import('@reticulum/dacar').Operation}
 */
export function decodeCap(value) {
  if (!value) {
    throw new AuthorizationError("missing cap token");
  }
  const trimmed = value.trim();
  try {
    return Operation.fromPayload(base64UrlToBytes(trimmed));
  } catch {
    // fall through to the hex form
  }
  try {
    return Operation.fromPayload(hexToBytes(trimmed));
  } catch {
    throw new AuthorizationError("malformed cap token payload");
  }
}

/**
 * Issues capability grants for a share on behalf of its owner. The
 * authority holds the owner's `@reticulum/core` Identity and the
 * namespace salt. The owner hash is the identity's own RNS identity
 * hash — the issuer convention the dacar CLI and the canonical Python
 * implementation use, so grant operations verify across all three.
 * Receivers pin the owner's identity hash and Ed25519 public key plus
 * the namespace salt out-of-band.
 */
export class ShareAuthority {
  /**
   * @param {string} share
   * @param {import('@reticulum/core').Identity} ownerIdentity
   * @param {Uint8Array} [salt]
   * @param {{ now(): bigint }} [clock]
   */
  constructor(share, ownerIdentity, salt, clock) {
    this.share = share;
    this.objectId = shareObject(share);
    this.ownerIdentity = ownerIdentity;
    this.ownerHash = ownerIdentity.identityHash;
    this.salt = salt ? new Uint8Array(salt) : new Uint8Array(SALT_SIZE);
    this.hasher = new NamespaceHasher(this.salt);
    this.clock = clock || new Clock();
  }

  /**
   * Mint a signed GRANT operation on this share, base64url-encoded.
   *
   * @param {string} relation
   * @param {Uint8Array} granteeHash
   * @returns {Promise<string>}
   */
  async mint(relation, granteeHash) {
    return this.mintGrant(this.objectId, relation, granteeHash);
  }

  /**
   * Mint an `execute` grant for a remote-execution command.
   *
   * @param {string} cmd
   * @param {Uint8Array} granteeHash
   * @returns {Promise<string>}
   */
  async mintCommand(cmd, granteeHash) {
    return this.mintGrant(
      `${CMD_OBJECT_PREFIX}:${cmd}`,
      RELATION_EXECUTE,
      granteeHash,
    );
  }

  /**
   * Mint a signed GRANT operation on an arbitrary object.
   *
   * @param {string} objectId
   * @param {string} relation
   * @param {Uint8Array} granteeHash
   * @returns {Promise<string>}
   */
  async mintGrant(objectId, relation, granteeHash) {
    return this._issue(objectId, relation, granteeHash, Action.GRANT);
  }

  /**
   * Mint a signed REVOKE operation, base64url-encoded.
   *
   * @param {string} relation
   * @param {Uint8Array} granteeHash
   * @returns {Promise<string>}
   */
  async revoke(relation, granteeHash) {
    return this._issue(this.objectId, relation, granteeHash, Action.REVOKE);
  }

  async _issue(objectId, relation, granteeHash, action) {
    const tuple = await Tuple.fromPlaintext({
      objectId,
      relation,
      grantee: granteeHash,
      issuer: this.ownerHash,
      hasher: this.hasher,
    });
    const operation = new Operation({ tuple, action, hlc: this.clock.now() });
    const signed = await operation.sign(this.ownerIdentity);
    return encodeCap(signed);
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
   * Receiver-side replicated policy for shares under one namespace salt.
   *
   * `ownerHash` is one 16-byte anchor or an array of them (§9.4
   * provisioning pair); with an array, `ownerPublicKey` is either a Map
   * keyed by 16-byte anchor hash or an array parallel to the anchors.
   * An empty anchor array builds a fail-closed policy: every authorize
   * and every delta ingest throws until the receiver is provisioned.
   *
   * @param {Uint8Array|Uint8Array[]} ownerHash
   * @param {Uint8Array} [salt]
   * @param {Uint8Array|Uint8Array[]|Map<Uint8Array,Uint8Array>} [ownerPublicKey]
   */
  constructor(ownerHash, salt, ownerPublicKey) {
    const anchors = Array.isArray(ownerHash) ? ownerHash : [ownerHash];
    this.anchors = anchors;
    this.ownerHash = anchors[0] ?? null;
    this.salt = salt ? new Uint8Array(salt) : new Uint8Array(SALT_SIZE);
    this.state = new StateVector();
    this.keyring = new Keyring();
    if (ownerPublicKey) {
      if (ownerPublicKey instanceof Map) {
        for (const [anchor, key] of ownerPublicKey) {
          this.keyring.registerSingle(anchor, key);
        }
      } else if (Array.isArray(ownerPublicKey)) {
        if (ownerPublicKey.length !== anchors.length) {
          throw new Error("one public key per anchored identity is required");
        }
        for (let i = 0; i < anchors.length; i++) {
          this.keyring.registerSingle(anchors[i], ownerPublicKey[i]);
        }
      } else {
        if (anchors.length !== 1) {
          throw new Error("a single public key anchors exactly one identity");
        }
        this.keyring.registerSingle(anchors[0], ownerPublicKey);
      }
    }
    this.engine = null;
    if (anchors.length > 0) {
      this.engine = new Engine(
        new Config({ rootTrustAnchors: anchors, primarySalt: this.salt }),
        this.state,
      );
    } // else: §9.4 fail closed — no anchors, no evaluation
  }

  /** §9.4: a receiver with no trust anchors fails closed. */
  #failClosed() {
    if (!this.engine) {
      throw new AuthorizationError("no trust anchors — fail closed");
    }
  }

  /**
   * Verify-on-ingest and apply one Dacar §5.3 operation into state.
   * The ingest path for policy deltas carried by the §9 `cmd=lxm`
   * handler: the signature must verify against the keyring before the
   * CRDT state may mutate. Throws `AuthorizationError` — callers drop
   * the delta, never silently accept it.
   *
   * @param {import("@reticulum/dacar").Operation} operation
   */
  async applyOperation(operation) {
    this.#failClosed();
    if (!(await verifyOperation(operation, this.keyring))) {
      throw new AuthorizationError(
        "policy operation signature verification failed",
      );
    }
    this.state.apply(operation);
  }

  /**
   * Verify and apply a policy update (e.g. a REVOKE) into local state.
   * Policy updates travel over any channel — synced Dacar state, a
   * grade-0 admin envelope, or sneakernet — never as a job capability.
   *
   * @param {string} capValue
   */
  async applyPolicy(capValue) {
    await this.applyOperation(decodeCap(capValue));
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
    const relation = requiredRelation(cmd);
    if (relation === null) return;
    await this.authorizeObject(
      shareObject(share),
      relation,
      capValue,
      senderHash,
    );
  }

  /**
   * Authorize `relation` on `objectId` for `senderHash`.
   *
   * @param {string} objectId
   * @param {string} relation
   * @param {string} capValue
   * @param {Uint8Array} senderHash
   */
  async authorizeObject(objectId, relation, capValue, senderHash) {
    this.#failClosed();
    const operation = decodeCap(capValue);
    if (operation.action !== Action.GRANT) {
      throw new AuthorizationError("cap token is not a GRANT operation");
    }
    if (!(await verifyOperation(operation, this.keyring))) {
      throw new AuthorizationError("cap token signature verification failed");
    }
    this.state.apply(operation);
    if (!(await this.engine.evaluate(objectId, relation, senderHash))) {
      throw new AuthorizationError(
        `${Array.from(senderHash)
          .map((b) => b.toString(16).padStart(2, "0"))
          .join("")} lacks ${relation} on ${objectId}`,
      );
    }
  }
}

/**
 * Dacar issuer hash for an RNS identity's public key: SHA-256 over the
 * full 64-byte RNS public key (X25519 ‖ Ed25519), truncated to 16 bytes —
 * exactly `RNS.Identity.hash` and the issuer convention the dacar CLI
 * uses, so grant operations minted by either side verify on the other.
 *
 * @param {Uint8Array} publicKey 64-byte RNS public key
 * @returns {Promise<Uint8Array>}
 */
export async function ownerHashFromPublicKey(publicKey) {
  const bytes = new Uint8Array(publicKey);
  if (bytes.length !== 64) {
    throw new Error(
      `an RNS identity public key is 64 bytes (X25519 ‖ Ed25519), got ${bytes.length}`,
    );
  }
  return hexToBytes((await sha256Hex(bytes)).slice(0, 32));
}

/**
 * Parse `--cap` provisions into unlabeled and share-labeled maps.
 * `write=TOKEN` labels only the relation; `notes/write=TOKEN` also names
 * the share it grants (share names are slugs, so the `/` disambiguates).
 * Unlabeled provisions are only valid when exactly one share is mounted.
 * Recognized relations are the share relations (`read`, `write`) and
 * `execute` for remote-execution commands.
 *
 * @param {string[]} [values]
 * @returns {{ unlabeled: Record<string, string>, labeled: Record<string, Record<string, string>> }}
 */
export function parseCaps(values) {
  /** @type {Record<string, string>} */
  const unlabeled = {};
  /** @type {Record<string, Record<string, string>>} */
  const labeled = {};
  for (const value of values ?? []) {
    const eq = value.indexOf("=");
    if (eq <= 0) {
      throw new Error(`malformed cap provision: ${JSON.stringify(value)}`);
    }
    const label = value.slice(0, eq);
    const token = value.slice(eq + 1);
    if (!token) {
      throw new Error(`malformed cap provision: ${JSON.stringify(value)}`);
    }
    let share = null;
    let relation = label;
    const slash = label.indexOf("/");
    if (slash !== -1) {
      share = label.slice(0, slash);
      relation = label.slice(slash + 1);
      if (!share) {
        throw new Error(`malformed cap provision: ${JSON.stringify(value)}`);
      }
    }
    if (!["read", "write", "execute"].includes(relation)) {
      throw new Error(
        `unknown relation in cap provision: ${JSON.stringify(relation)}`,
      );
    }
    if (/\s/.test(token)) {
      // cap tokens (base64url or hex) never contain whitespace; a spaced
      // value means tokens were pasted together
      throw new Error(
        `cap token for ${JSON.stringify(label)} contains whitespace`,
      );
    }
    const target =
      share === null ? unlabeled : (labeled[share] ?? (labeled[share] = {}));
    if (relation in target) {
      throw new Error(`duplicate cap provision for ${JSON.stringify(label)}`);
    }
    target[relation] = token;
  }
  return { unlabeled, labeled };
}

/**
 * Pre-minted capability tokens for a node that does not hold the owner
 * key — the finer-grained distribution model. Tokens are signed GRANT
 * operations minted out-of-band (e.g. by the dacar CLI or an owner's
 * ShareAuthority) and labeled by the relation they grant. On create,
 * share-relation tokens are verified against the pinned owner key and
 * checked to actually grant this node's identity on the share, so a
 * mistyped or stale token fails fast at startup instead of producing
 * jobs that every receiver rejects. Execute tokens are
 * signature-verified only — the receiving side enforces the command
 * object.
 */
export class ProvisionedCaps {
  /**
   * @param {Uint8Array} ownerHash
   * @param {Uint8Array} salt
   * @param {Uint8Array} ownerPublicKey 64-byte RNS public key
   * @param {Uint8Array} identityHash this node's identity hash
   * @param {{ share?: string|null, caps?: Record<string, string> }} [options]
   */
  constructor(
    ownerHash,
    salt,
    ownerPublicKey,
    identityHash,
    { share = null, caps = {} } = {},
  ) {
    this.ownerHash = ownerHash;
    this._tokens = { ...caps };
    this._pending =
      share === null
        ? null
        : this._verifyShare(share, salt, ownerPublicKey, identityHash);
  }

  /**
   * Construct and (when a share is named) verify the provisions — the
   * async equivalent of the Python constructor's fail-fast check.
   *
   * @param {Uint8Array} ownerHash
   * @param {Uint8Array} salt
   * @param {Uint8Array} ownerPublicKey
   * @param {Uint8Array} identityHash
   * @param {{ share?: string|null, caps?: Record<string, string> }} [options]
   * @returns {Promise<ProvisionedCaps>}
   */
  static async create(
    ownerHash,
    salt,
    ownerPublicKey,
    identityHash,
    options = {},
  ) {
    const authority = new ProvisionedCaps(
      ownerHash,
      salt,
      ownerPublicKey,
      identityHash,
      options,
    );
    if (authority._pending) await authority._pending;
    return authority;
  }

  /** @param {string} share @returns {Promise<void>} */
  async _verifyShare(share, salt, ownerPublicKey, identityHash) {
    const policy = new SharePolicy(this.ownerHash, salt, ownerPublicKey);
    for (const relation of [RELATION_READ, RELATION_WRITE]) {
      const token = this._tokens[relation];
      if (!token) continue;
      try {
        await policy.authorizeObject(
          shareObject(share),
          relation,
          token,
          identityHash,
        );
      } catch (error) {
        throw new Error(
          `provisioned ${relation} cap does not grant this node on ${share}: ${error.message}`,
        );
      }
    }
  }

  /**
   * Return the provisioned token for `relation` (interface twin of
   * `ShareAuthority.mint`).
   *
   * @param {string} relation
   * @returns {Promise<string>}
   */
  async mint(relation) {
    return this._grant(relation);
  }

  /**
   * Return the provisioned token for `relation` (interface twin of
   * `ShareAuthority.mintGrant`).
   *
   * @param {string} _objectId
   * @param {string} relation
   * @returns {Promise<string>}
   */
  async mintGrant(_objectId, relation) {
    return this._grant(relation);
  }

  /**
   * Return the provisioned `execute` token (interface twin of
   * `ShareAuthority.mintCommand`).
   *
   * @param {string} _cmd
   * @returns {Promise<string>}
   */
  async mintCommand(_cmd) {
    return this._grant(RELATION_EXECUTE);
  }

  /** @param {string} relation @returns {string} */
  _grant(relation) {
    const token = this._tokens[relation];
    if (!token) {
      throw new MissingCapError(`no provisioned ${relation} cap for this node`);
    }
    return token;
  }
}
