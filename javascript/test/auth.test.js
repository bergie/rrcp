import assert from "node:assert/strict";
import test from "node:test";
import { Identity } from "@reticulum/core";
import { packHlc } from "@reticulum/dacar";

import {
  AuthorizationError,
  decodeCap,
  encodeCap,
  RELATION_READ,
  RELATION_WRITE,
  requiredRelation,
  ShareAuthority,
  SharePolicy,
  shareObject,
} from "../src/auth.js";

const SALT = new Uint8Array(32).map((_, i) => i);

/** @param {number} seed @returns {Uint8Array} */
function peer(seed) {
  const bytes = new Uint8Array(16);
  for (let i = 0; i < 16; i++) bytes[i] = (seed + i) & 0xff;
  return bytes;
}

/**
 * Clock minting current-wall-time HLCs with an increasing logical
 * counter — recent enough to pass the dacar §9 intake horizon, and
 * strictly increasing so GRANT/REVOKE ordering is deterministic.
 */
class FixedClock {
  constructor() {
    this._logical = 0n;
  }

  /** @returns {bigint} */
  now() {
    return packHlc(Date.now(), Number(this._logical++));
  }
}

/** Deterministic 64-byte private key material: x25519 ‖ ed25519. */
const OWNER_SEED = new Uint8Array(64).map((_, i) => (200 + i) & 0xff);

/** A genuinely different key for rogue-signer tests. */
const ROGUE_SEED = new Uint8Array(64).map((_, i) => (100 + i) & 0xff);

/** @returns {Promise<{ identity: Identity, hash: Uint8Array, publicKey: Uint8Array }>} */
async function makeOwner() {
  const identity = await Identity.fromPrivateKey(OWNER_SEED);
  return {
    identity,
    hash: identity.identityHash,
    publicKey: await identity.getPublicKey(),
  };
}

test("sync verbs map to relations; non-share commands are unscoped", () => {
  assert.equal(requiredRelation("sync-manifest"), RELATION_WRITE);
  assert.equal(requiredRelation("sync-delta"), RELATION_WRITE);
  assert.equal(requiredRelation("sync-pull"), RELATION_READ);
  assert.equal(requiredRelation("rrcp-ccs"), null);
  assert.equal(requiredRelation("unknown-cmd"), null);
  assert.equal(shareObject("notes"), "rrcp:sync:notes");
});

test("capability tokens round-trip through encode/decode", async () => {
  const { identity, hash } = await makeOwner();
  const authority = new ShareAuthority("notes", identity, SALT, new FixedClock());
  const cap = await authority.mint(RELATION_WRITE, peer(3));
  const operation = decodeCap(cap);
  assert.deepEqual(operation.tuple.grantee, peer(3));
  assert.equal(encodeCap(operation), cap);
});

test("write cap authorizes delta and manifest; read cap authorizes pull", async () => {
  const { identity, hash, publicKey } = await makeOwner();
  const sender = peer(3);
  const policy = new SharePolicy(hash, SALT, publicKey);
  const authority = new ShareAuthority("notes", identity, SALT, new FixedClock());
  await policy.authorize(
    "sync-delta",
    await authority.mint(RELATION_WRITE, sender),
    sender,
    "notes",
  );
  await policy.authorize(
    "sync-manifest",
    await authority.mint(RELATION_WRITE, sender),
    sender,
    "notes",
  );
  await policy.authorize(
    "sync-pull",
    await authority.mint(RELATION_READ, sender),
    sender,
    "notes",
  );
});

test("missing, malformed, foreign-key, and wrong-relation caps rejected", async () => {
  const { identity, hash, publicKey } = await makeOwner();
  const sender = peer(3);
  const policy = new SharePolicy(hash, SALT, publicKey);
  const authority = new ShareAuthority("notes", identity, SALT, new FixedClock());

  await assert.rejects(
    () => policy.authorize("sync-delta", "", sender, "notes"),
    AuthorizationError,
  );
  for (const garbage of ["not-a-token", "!!!!", "aGVsbG8="]) {
    await assert.rejects(
      () => policy.authorize("sync-delta", garbage, sender, "notes"),
      AuthorizationError,
    );
  }
  // foreign signer
  const rogue = new ShareAuthority(
    "notes",
    await Identity.fromPrivateKey(ROGUE_SEED),
    SALT,
    new FixedClock(),
  );
  const rogueCap = await rogue.mint(RELATION_WRITE, sender);
  await assert.rejects(
    () => policy.authorize("sync-delta", rogueCap, sender, "notes"),
    AuthorizationError,
  );
  // read cap cannot authorize a write command
  const readCap = await authority.mint(RELATION_READ, sender);
  await assert.rejects(
    () => policy.authorize("sync-delta", readCap, sender, "notes"),
    AuthorizationError,
  );
  // wrong share
  const writeCap = await authority.mint(RELATION_WRITE, sender);
  await assert.rejects(
    () => policy.authorize("sync-delta", writeCap, sender, "books"),
    AuthorizationError,
  );
  // grant for a different peer than the claimed sender: fresh policy so
  // earlier applied grants in this test cannot leak into the verdict
  const fresh = new SharePolicy(hash, SALT, publicKey);
  const strangerCap = await authority.mint(RELATION_WRITE, peer(9));
  await assert.rejects(
    () => fresh.authorize("sync-delta", strangerCap, sender, "notes"),
    AuthorizationError,
  );
});

test("revocation beats replayed grant; revoke token is not a job capability", async () => {
  const { identity, hash, publicKey } = await makeOwner();
  const sender = peer(3);
  const policy = new SharePolicy(hash, SALT, publicKey);
  const authority = new ShareAuthority("notes", identity, SALT, new FixedClock());
  const grant = await authority.mint(RELATION_WRITE, sender);
  await policy.authorize("sync-delta", grant, sender, "notes");
  const revoke = await authority.revoke(RELATION_WRITE, sender);
  // revocations propagate as policy updates, not job capabilities
  await policy.applyPolicy(revoke);
  await assert.rejects(
    () => policy.authorize("sync-delta", grant, sender, "notes"),
    AuthorizationError,
  );
  await assert.rejects(
    () => policy.authorize("sync-delta", revoke, sender, "notes"),
    AuthorizationError,
  );
});

test("rw scope means holding both relations separately", async () => {
  const { identity, hash, publicKey } = await makeOwner();
  const sender = peer(3);
  const policy = new SharePolicy(hash, SALT, publicKey);
  const authority = new ShareAuthority("notes", identity, SALT, new FixedClock());
  await policy.authorize(
    "sync-pull",
    await authority.mint(RELATION_READ, sender),
    sender,
    "notes",
  );
  await policy.authorize(
    "sync-delta",
    await authority.mint(RELATION_WRITE, sender),
    sender,
    "notes",
  );
});

test("hex cap tokens decode (the dacar CLI grant form)", async () => {
  const { identity } = await makeOwner();
  const authority = new ShareAuthority("notes", identity, SALT, new FixedClock());
  const base64urlCap = await authority.mint(RELATION_WRITE, peer(3));
  const hexCap = Buffer.from(decodeCap(base64urlCap).toPayload()).toString("hex");
  // hex caps decode exactly like base64url ones, whitespace tolerated
  const operation = decodeCap(hexCap);
  assert.deepEqual(operation.tuple.grantee, peer(3));
  assert.deepEqual(decodeCap(` ${hexCap.toUpperCase()}\n`).tuple.grantee, peer(3));
});
