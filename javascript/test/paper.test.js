// Sealed LXMF paper message primitives — SPEC.md §9.
//
// Unit tests for src/paper.js (the cmd=lxm payload format) plus
// cross-checks against the upstream @reticulum/lxmf Message API: a
// packet sealed by the library unseals through rrcp.paper and vice
// versa, so the two ports and the upstream format stay interoperable.

import assert from "node:assert/strict";
import test from "node:test";

import {
  Destination,
  DestType,
  Identity,
  MsgPack as MicroMsgPack,
} from "@reticulum/core";
import { Message as LXMessage } from "@reticulum/lxmf/src/message.js";
import {
  DELIVERY_FULL_NAME,
  DESTINATION_LENGTH,
  deliveryDestinationHash,
  PaperError,
  parsePayload,
  SIGNATURE_LENGTH,
  seal,
  sealUri,
  TITLE_DACAR_DELTA,
  unseal,
} from "../src/paper.js";
import { sha256Hex } from "../src/sha256.js";

const T0 = 1700000000;
const DELTA = new Uint8Array([0x92, 0x01, 0x02]);

/** @returns {Promise<Identity>} */
async function makeIdentity(seed) {
  return await Identity.fromPrivateKey(
    new Uint8Array(64).map((_, i) => (seed + i) & 0xff),
  );
}

test("seal/unseal round trip", async () => {
  const recipient = await makeIdentity(10);
  const sender = await makeIdentity(20);
  const packet = await seal(recipient, sender, {
    title: TITLE_DACAR_DELTA,
    content: DELTA,
    fields: { via: "test" },
    timestamp: T0,
  });
  const unsealed = await unseal(packet, recipient);
  assert.equal(unsealed.title, TITLE_DACAR_DELTA);
  assert.deepEqual(unsealed.content, DELTA);
  assert.deepEqual(unsealed.fields, { via: "test" });
  assert.deepEqual(unsealed.sourceHash, sender.identityHash);
  assert.deepEqual(unsealed.destHash, await deliveryDestinationHash(recipient));
  // the sender identity is unknown to this process: reported honestly
  assert.equal(unsealed.signatureValid, null);
});

test("unseal verifies the signature when the resolver knows the sender", async () => {
  const recipient = await makeIdentity(11);
  const sender = await makeIdentity(21);
  const packet = await seal(recipient, sender, {
    title: TITLE_DACAR_DELTA,
    content: DELTA,
    timestamp: T0,
  });
  const unsealed = await unseal(packet, recipient, {
    identityResolver: async () => sender,
  });
  assert.equal(unsealed.signatureValid, true);
});

test("wrong recipient fails unseal", async () => {
  const recipient = await makeIdentity(12);
  const sender = await makeIdentity(22);
  const stranger = await makeIdentity(32);
  const packet = await seal(recipient, sender, {
    title: TITLE_DACAR_DELTA,
    content: DELTA,
    timestamp: T0,
  });
  await assert.rejects(() => unseal(packet, stranger), PaperError);
});

test("malformed payloads are rejected", async () => {
  const recipient = await makeIdentity(13);
  await assert.rejects(() => unseal(new Uint8Array(4), recipient), PaperError);
  await assert.rejects(
    () => unseal("lxm://!!!not-base64!!!", recipient),
    PaperError,
  );
});

test("seal needs a timestamp", async () => {
  const recipient = await makeIdentity(14);
  const sender = await makeIdentity(24);
  await assert.rejects(
    () =>
      seal(recipient, sender, {
        title: "t",
        content: DELTA,
        timestamp: undefined,
      }),
    PaperError,
  );
});

test("lxm:// URI round trip", async () => {
  const recipient = await makeIdentity(15);
  const sender = await makeIdentity(25);
  const packet = await seal(recipient, sender, {
    title: TITLE_DACAR_DELTA,
    content: DELTA,
    timestamp: T0,
  });
  const uri = sealUri(packet);
  assert.ok(uri.startsWith("lxm://"));
  const unsealed = await unseal(uri, recipient);
  assert.equal(unsealed.title, TITLE_DACAR_DELTA);
  assert.deepEqual(unsealed.content, DELTA);
});

test("parsePayload accepts raw bytes and URIs, rejects junk", async () => {
  assert.throws(
    () => parsePayload(new TextEncoder().encode("junk")),
    PaperError,
  );
  assert.deepEqual(
    parsePayload(new TextEncoder().encode("  lxm://abcd  ")),
    LXMessage.paperDataFromUri("lxm://abcd"),
  );
});

test("upstream library seal unseals through rrcp.paper", async () => {
  const recipient = await makeIdentity(16);
  const sender = await makeIdentity(26);
  const destination = await Destination.OUT(
    DELIVERY_FULL_NAME,
    DestType.SINGLE,
    recipient,
  );
  const message = new LXMessage({
    sourceHash: sender.identityHash,
    destinationHash: destination.destinationHash,
    timestamp: T0,
    title: TITLE_DACAR_DELTA,
    content: DELTA,
    fields: { n: 1 },
  });
  const { paperData } = await message.toPaperData(sender, destination);
  const unsealed = await unseal(paperData, recipient, {
    identityResolver: async () => sender,
  });
  assert.equal(unsealed.title, TITLE_DACAR_DELTA);
  assert.deepEqual(unsealed.content, DELTA);
  assert.equal(unsealed.signatureValid, true);
});

test("rrcp.paper seal matches the upstream wire form", async () => {
  const recipient = await makeIdentity(17);
  const sender = await makeIdentity(27);
  const packet = await seal(recipient, sender, {
    title: TITLE_DACAR_DELTA,
    content: DELTA,
    fields: { n: 2 },
    timestamp: T0,
  });
  // the upstream Message API decodes content lossily as UTF-8 text, so
  // the wire-form check decrypts and unpacks the container directly —
  // the same element layout the upstream library documents (§5.3)
  const deliveryDestination = await Destination.OUT(
    DELIVERY_FULL_NAME,
    DestType.SINGLE,
    recipient,
  );
  const plaintext = await deliveryDestination.decrypt(
    packet.subarray(DESTINATION_LENGTH),
  );
  assert.ok(plaintext !== null);
  assert.deepEqual(
    plaintext.subarray(0, DESTINATION_LENGTH),
    sender.identityHash,
  );
  const decoded = MicroMsgPack.decode(
    plaintext.subarray(DESTINATION_LENGTH + SIGNATURE_LENGTH),
  );
  assert.equal(typeof decoded[0], "number");
  assert.equal(new TextDecoder().decode(decoded[1]), TITLE_DACAR_DELTA);
  assert.deepEqual(decoded[2], DELTA);
  assert.deepEqual(decoded[3], { n: 2 });
  // signature over dest_hash || source_hash || packed_payload, plus the
  // message hash — the upstream derivation
  const packedPayload = plaintext.subarray(
    DESTINATION_LENGTH + SIGNATURE_LENGTH,
  );
  const hashedPart = new Uint8Array(
    2 * DESTINATION_LENGTH + packedPayload.length,
  );
  hashedPart.set(packet.subarray(0, DESTINATION_LENGTH), 0);
  hashedPart.set(sender.identityHash, DESTINATION_LENGTH);
  hashedPart.set(packedPayload, 2 * DESTINATION_LENGTH);
  const messageHash = hexToBytes(sha256Hex(hashedPart));
  const signedPart = new Uint8Array(hashedPart.length + messageHash.length);
  signedPart.set(hashedPart, 0);
  signedPart.set(messageHash, hashedPart.length);
  const signature = plaintext.subarray(
    DESTINATION_LENGTH,
    DESTINATION_LENGTH + SIGNATURE_LENGTH,
  );
  assert.equal(await sender.validate(signature, signedPart), true);
});

test("a typical delta batch fits the §4.3 paper CLA 2 KB budget", async () => {
  const recipient = await makeIdentity(18);
  const sender = await makeIdentity(28);
  const tokens = Array.from(
    { length: 6 },
    () => new Uint8Array([0x92, 0x01, 0x02]),
  );
  const packet = await seal(recipient, sender, {
    title: "dacar/sync/batch",
    content: MicroMsgPack.encode(tokens),
    timestamp: T0,
  });
  assert.ok(packet.length < 2048);
});

/** @param {string} hex @returns {Uint8Array} */
function hexToBytes(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length / 2; i++)
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return bytes;
}
