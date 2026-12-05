// Sealed LXMF Paper Message seal/unseal — SPEC.md §9 (cmd=lxm).
//
// Canonical implementation: python/rrcp/paper.py. The cmd=lxm handler's
// payloads are upstream LXMF paper packets: a 16-byte `lxmf.delivery`
// destination hash followed by the destination's RNS identity encryption
// (ephemeral X25519 ECDH, HKDF-SHA256, Fernet AES-128-CBC + HMAC) of the
// clear form source_hash(16) || signature(64) || msgpack[timestamp, title,
// content, fields]. The container is built directly over @reticulum/core
// primitives (Identity.encrypt/decrypt, MicroMsgPack's canonical
// float64/bin encoding) — byte-identical with the Python port; the
// upstream @reticulum/lxmf Message is NOT used because its receive path
// decodes content as UTF-8 text with replacement, which would corrupt
// binary delta payloads.

import { MicroMsgPack } from "@reticulum/core/src/utils/msgpack.js";
import { sha256Hex } from "./sha256.js";

/** The `lxmf.delivery` destination every paper packet addresses. */
export const DELIVERY_FULL_NAME = "lxmf.delivery";

/** Destination hash length (truncated identity hash). */
export const DESTINATION_LENGTH = 16;

/** Ed25519 signature length. */
export const SIGNATURE_LENGTH = 64;

/** X25519 ephemeral public key length preceding every ciphertext token. */
export const EPHEMERAL_KEY_LENGTH = 32;

/** Paper packets always start with the clear destination hash. */
export const MIN_PACKET_LENGTH = DESTINATION_LENGTH + EPHEMERAL_KEY_LENGTH + 1;

/** `lxm://` URI scheme prefix for paper messages (upstream LXMF). */
export const URI_PREFIX = "lxm://";

/** LXMF titles the §9 title dispatch routes; anything else is local policy. */
export const TITLE_DACAR_DELTA = "dacar/sync/delta";
export const TITLE_DACAR_BATCH = "dacar/sync/batch";

/** A paper payload is malformed, undecryptable, or not paper at all. */
export class PaperError extends Error {}

/** One unsealed paper message: its LXMF fields and signature status. */
export class UnsealedPaper {
  /**
   * @param {{
   *   destHash: Uint8Array, sourceHash: Uint8Array, signature: Uint8Array,
   *   timestamp: number, title: string, content: Uint8Array, fields: any,
   *   signatureValid: boolean|null,
   * }} parts
   */
  constructor({
    destHash,
    sourceHash,
    signature,
    timestamp,
    title,
    content,
    fields,
  }) {
    this.destHash = destHash;
    this.sourceHash = sourceHash;
    this.signature = signature;
    this.timestamp = timestamp;
    this.title = title;
    this.content = content;
    this.fields = fields ?? {};
    // `true` when the packet's Ed25519 signature verifies against the
    // sender's known public key, `false` when the key is known and the
    // signature is wrong, `null` when the sender's identity is unknown —
    // reported honestly (factotum-like.md §4.3); the enclosed Dacar
    // delta's own signature is the sole authority on any grant (§9.2).
    this.signatureValid = null;
  }
}

/**
 * The 16-byte `lxmf.delivery` destination hash for an identity, mirroring
 * the Python `Destination.hash_from_name_and_identity` derivation:
 * SHA256(SHA256(name)[:10] || identityHash)[:16].
 *
 * @param {import("@reticulum/core").Identity} identity
 * @returns {Promise<Uint8Array>}
 */
export async function deliveryDestinationHash(identity) {
  const nameBytes = new TextEncoder().encode(DELIVERY_FULL_NAME);
  const nameHash = hexToBytes(sha256Hex(nameBytes)).subarray(0, 10);
  const combined = new Uint8Array(
    nameHash.length + identity.identityHash.length,
  );
  combined.set(nameHash, 0);
  combined.set(identity.identityHash, nameHash.length);
  return hexToBytes(sha256Hex(combined)).subarray(0, 16);
}

/**
 * Pack the LXMF payload with the canonical umsgpack encoding: timestamp
 * always float64, title/content always bin (strings UTF-8 → bin), fields
 * as a msgpack map.
 *
 * @param {number} timestamp
 * @param {string|Uint8Array} title
 * @param {string|Uint8Array} content
 * @param {Record<string, any>} fields
 * @returns {Uint8Array}
 */
function packPayload(timestamp, title, content, fields) {
  const toBin = /** @param {string|Uint8Array} v */ (v) =>
    v instanceof Uint8Array
      ? MicroMsgPack.encode(v)
      : MicroMsgPack.encode(new TextEncoder().encode(v ?? ""));
  const elements = [
    MicroMsgPack.encodeFloat64(timestamp),
    toBin(title),
    toBin(content),
    MicroMsgPack.encode(fields ?? {}),
  ];
  // a fixarray header over the four element encodings — the same
  // canonical umsgpack shape the upstream LXMF library produces
  const header = new Uint8Array([0x90 | elements.length]);
  let total = header.length;
  for (const element of elements) total += element.length;
  const out = new Uint8Array(total);
  let offset = 0;
  out.set(header, 0);
  offset = header.length;
  for (const element of elements) {
    out.set(element, offset);
    offset += element.length;
  }
  return out;
}

/**
 * Seal a title/content pair into a paper packet for the recipient.
 *
 * @param {import("@reticulum/core").Identity} recipientIdentity the
 *        recipient's RNS identity (public half is enough for sealing)
 * @param {import("@reticulum/core").Identity} senderIdentity
 * @param {{ title: string, content: Uint8Array, fields?: Record<string, any>, timestamp?: number }} parts
 * @returns {Promise<Uint8Array>} the paper packet bytes
 */
export async function seal(
  recipientIdentity,
  senderIdentity,
  { title, content, fields, timestamp },
) {
  if (timestamp === undefined) {
    throw new PaperError("a paper seal needs an explicit timestamp");
  }
  const destHash = await deliveryDestinationHash(recipientIdentity);
  const packedPayload = packPayload(timestamp, title, content, fields ?? {});
  const hashedPart = new Uint8Array(
    destHash.length + senderIdentity.identityHash.length + packedPayload.length,
  );
  hashedPart.set(destHash, 0);
  hashedPart.set(senderIdentity.identityHash, destHash.length);
  hashedPart.set(
    packedPayload,
    destHash.length + senderIdentity.identityHash.length,
  );
  const messageHash = await sha256Bytes(hashedPart);
  const signedPart = new Uint8Array(hashedPart.length + messageHash.length);
  signedPart.set(hashedPart, 0);
  signedPart.set(messageHash, hashedPart.length);
  const signature = await senderIdentity.sign(signedPart);
  const packed = new Uint8Array(
    destHash.length +
      senderIdentity.identityHash.length +
      signature.length +
      packedPayload.length,
  );
  packed.set(destHash, 0);
  packed.set(senderIdentity.identityHash, destHash.length);
  packed.set(signature, destHash.length + senderIdentity.identityHash.length);
  packed.set(
    packedPayload,
    destHash.length + senderIdentity.identityHash.length + signature.length,
  );
  // identity-level encryption (ephemeral X25519 for the recipient's key)
  const encrypted = await recipientIdentity.encrypt(
    packed.subarray(DESTINATION_LENGTH),
  );
  const paperPacket = new Uint8Array(DESTINATION_LENGTH + encrypted.length);
  paperPacket.set(packed.subarray(0, DESTINATION_LENGTH), 0);
  paperPacket.set(encrypted, DESTINATION_LENGTH);
  return paperPacket;
}

/**
 * Return the `lxm://` URI of a sealed packet (URL-safe base64, padding
 * stripped).
 *
 * @param {Uint8Array} paperData
 * @returns {string}
 */
export function sealUri(paperData) {
  return `${URI_PREFIX}${bytesToBase64Url(paperData)}`;
}

/**
 * Parse an `lxm://` URI back into the raw encrypted paper data.
 *
 * @param {string} uri
 * @returns {Uint8Array}
 */
function uriToPaperData(uri) {
  const prefix = `${URI_PREFIX}`;
  if (!uri.toLowerCase().startsWith(prefix)) {
    throw new PaperError(
      `Not an LXMF paper URI: expected the '${prefix}' scheme prefix`,
    );
  }
  const body = uri.slice(prefix.length).replace(/\//g, "");
  return base64UrlToBytes(body);
}

/**
 * Normalize an envelope payload into paper packet bytes: the raw packet
 * bytes or an `lxm://` URI (whitespace trimmed) — the same dual form
 * factotum's unseal accepts.
 *
 * @param {Uint8Array|string} payload
 * @returns {Uint8Array}
 */
export function parsePayload(payload) {
  if (typeof payload === "string") {
    return uriToPaperData(payload.trim());
  }
  const text = new TextDecoder().decode(payload).trim();
  if (text.slice(0, URI_PREFIX.length).toLowerCase() === URI_PREFIX) {
    return uriToPaperData(text);
  }
  if (payload.length < MIN_PACKET_LENGTH) {
    throw new PaperError(`paper payload too short: ${payload.length} bytes`);
  }
  return payload;
}

/**
 * Unseal a paper packet with the local node's RNS identity.
 *
 * @param {Uint8Array|string} payload raw packet bytes or an `lxm://` URI
 * @param {import("@reticulum/core").Identity} localIdentity the daemon's
 *        RNS identity; its `lxmf.delivery` destination decrypts
 * @param {{ identityResolver?: (sourceHash: Uint8Array) => Promise<any|null>|any|null }} [options]
 * @returns {Promise<UnsealedPaper>}
 */
export async function unseal(payload, localIdentity, options = {}) {
  const packet = parsePayload(payload);
  const destHash = packet.subarray(0, DESTINATION_LENGTH);
  let plaintext;
  try {
    plaintext = await localIdentity.decrypt(
      packet.subarray(DESTINATION_LENGTH),
    );
  } catch (error) {
    throw new PaperError("paper packet does not decrypt under this node", {
      cause: error,
    });
  }
  if (plaintext === null || plaintext.length < SIGNATURE_LENGTH) {
    throw new PaperError("paper packet does not decrypt under this node");
  }
  const sourceHash = plaintext.subarray(0, DESTINATION_LENGTH);
  const signature = plaintext.subarray(
    DESTINATION_LENGTH,
    DESTINATION_LENGTH + SIGNATURE_LENGTH,
  );
  let packedPayload = plaintext.subarray(DESTINATION_LENGTH + SIGNATURE_LENGTH);
  /** @type {any[]} */
  let decoded;
  try {
    decoded = MicroMsgPack.decode(packedPayload);
  } catch (error) {
    throw new PaperError("paper payload is not a msgpack LXMF payload", {
      cause: error,
    });
  }
  if (!Array.isArray(decoded) || decoded.length < 4) {
    throw new PaperError("paper payload is not a LXMF message");
  }
  // stamp stripping matches upstream: the stamp rides element [4] and
  // the signed container is the canonically re-encoded stamp-free
  // four-element payload
  if (decoded.length > 4) {
    packedPayload = packPayload(decoded[0], decoded[1], decoded[2], decoded[3]);
  }
  const hashedPart = new Uint8Array(
    destHash.length + sourceHash.length + packedPayload.length,
  );
  hashedPart.set(destHash, 0);
  hashedPart.set(sourceHash, destHash.length);
  hashedPart.set(packedPayload, destHash.length + sourceHash.length);
  const messageHash = await sha256Bytes(hashedPart);
  const signedPart = new Uint8Array(hashedPart.length + messageHash.length);
  signedPart.set(hashedPart, 0);
  signedPart.set(messageHash, hashedPart.length);
  const [timestamp, title, content, fields] = decoded;
  const unsealed = new UnsealedPaper({
    destHash,
    sourceHash,
    signature,
    timestamp,
    title:
      typeof title === "string"
        ? title
        : new TextDecoder().decode(title ?? new Uint8Array(0)),
    content:
      content instanceof Uint8Array
        ? content
        : new TextEncoder().encode(content ?? ""),
    fields,
  });
  // the resolver is wired by the host (e.g. the Reticulum transport's
  // known-destinations table); without one the signature stays `null` —
  // reported honestly, never gating delivery (§9.2)
  const resolver = options.identityResolver ?? null;
  if (resolver) {
    try {
      const sender = await resolver(unsealed.sourceHash);
      if (sender) {
        try {
          unsealed.signatureValid = await sender.validate(
            signature,
            signedPart,
          );
        } catch {
          unsealed.signatureValid = false;
        }
      }
    } catch {
      // resolver failures mean unknown
    }
  }
  return unsealed;
}

/** @param {Uint8Array} bytes @returns {Promise<Uint8Array>} */
async function sha256Bytes(bytes) {
  return hexToBytes(sha256Hex(bytes));
}

/** @param {Uint8Array} bytes @returns {string} */
function bytesToBase64Url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

/** @param {string} text @returns {Uint8Array} */
function base64UrlToBytes(text) {
  let binary;
  try {
    const padded = text.replace(/-/g, "+").replace(/_/g, "/");
    binary = atob(padded + "=".repeat((4 - (padded.length % 4)) % 4));
  } catch (error) {
    throw new PaperError("malformed lxm:// URI payload", { cause: error });
  }
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

/** @param {Uint8Array} bytes @returns {string} */
function hexToBytes(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}
