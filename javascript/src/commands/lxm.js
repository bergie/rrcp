// `lxm` — sealed-paper payload delivery (SPEC.md §9).
//
// Canonical implementation: python/rrcp/commands/lxm.py. The §9
// grant-sync handler: unseal the paper packet (raw bytes or an `lxm://`
// URI) with this node's RNS identity, then dispatch the plaintext
// payload by LXMF title — `dacar/sync/delta` merges one verified Dacar
// delta into the dispatcher's SharePolicy state, `dacar/sync/batch`
// applies every element of a msgpack array individually (Dacar SPEC
// §11.2.4), and anything else is `title-denied`.
//
// Trust boundaries (§9.2): the envelope `cap` (evaluated by the
// dispatcher before this handler runs) answers "may this sender inject
// a paper job into my spool"; the delta's own issuer signature answers
// "is this grant real". The paper packet's Ed25519 signature is
// reported honestly but never gates delivery.

import { MsgPack as MicroMsgPack } from "@reticulum/core";
import { AuthorizationError, decodeCap } from "../auth.js";
import { CommandRejected } from "../dispatcher.js";
import {
  PaperError,
  seal,
  TITLE_DACAR_BATCH,
  TITLE_DACAR_DELTA,
  unseal,
} from "../paper.js";

/** Titles this handler routes; anything else is rejected (§9.1 step 2). */
export const ACCEPTED_TITLES = new Set([TITLE_DACAR_DELTA, TITLE_DACAR_BATCH]);

/**
 * Build the `cmd=lxm` handler bound to the node's policy and identity.
 *
 * @param {import("../auth.js").SharePolicy} policy the receiver-side
 *        policy state the deltas merge into
 * @param {import("@reticulum/core").Identity} localIdentity the daemon's
 *        RNS identity (the `lxmf.delivery` private half unseals with)
 * @param {{ identityResolver?: (sourceHash: Uint8Array) => Promise<any|null>|any|null }} [options]
 * @returns {(envelope: any, args: Record<string, string>, context?: any) => Promise<void>}
 */
export function buildLxmHandler(policy, localIdentity, options = {}) {
  return async function lxm(envelope, _args, context) {
    /** @type {import("../paper.js").UnsealedPaper} */
    let unsealed;
    try {
      unsealed = await unseal(envelope.payload, localIdentity, options);
    } catch (error) {
      if (!(error instanceof PaperError)) throw error;
      throw new CommandRejected("unseal-failed");
    }
    if (context) {
      // §5 receipt, §9.1: the unsealed contents surface on the receipt
      // regardless of dispatch outcome, so hosts whose policy store
      // lives above the dispatcher (e.g. a graph-owned Dacar store) can
      // apply the same verified operations
      context.paper = {
        title: unsealed.title,
        source: Array.from(unsealed.sourceHash)
          .map((b) => b.toString(16).padStart(2, "0"))
          .join(""),
        content: unsealed.content,
      };
    }
    if (!ACCEPTED_TITLES.has(unsealed.title)) {
      throw new CommandRejected("title-denied");
    }
    if (unsealed.title === TITLE_DACAR_DELTA) {
      await applyDelta(policy, unsealed.content);
      return;
    }
    // dacar/sync/batch: every element verified and applied individually,
    // invalid ones dropped alone (§11.2.4)
    let elements;
    try {
      elements = MicroMsgPack.decode(unsealed.content);
    } catch {
      throw new CommandRejected("malformed-batch");
    }
    if (!Array.isArray(elements)) {
      throw new CommandRejected("malformed-batch");
    }
    let merged = 0;
    for (const element of elements) {
      try {
        await applyDelta(policy, element);
        merged += 1;
      } catch (error) {
        if (!(error instanceof AuthorizationError)) throw error;
        globalThis.process?.stderr?.write(
          `rrcpd: lxm batch element dropped on job ${envelope.id}: ${error.message}\n`,
        );
      }
    }
    if (merged === 0) {
      throw new CommandRejected("batch-empty");
    }
  };
}

/**
 * Verify-on-ingest one delta payload into the policy state.
 *
 * @param {import("../auth.js").SharePolicy} policy
 * @param {Uint8Array|string} content the raw msgpack operation payload
 */
async function applyDelta(policy, content) {
  if (typeof content === "string") {
    content = new TextEncoder().encode(content);
  }
  if (!(content instanceof Uint8Array)) {
    throw new AuthorizationError("delta payload is not msgpack bytes");
  }
  let operation;
  try {
    operation = decodeCap(bytesToHex(content));
  } catch (error) {
    if (error instanceof AuthorizationError) {
      throw new AuthorizationError("malformed delta payload");
    }
    throw error;
  }
  await policy.applyOperation(operation);
}

/**
 * Seal Dacar operation tokens into one `cmd=lxm` payload. Tokens are
 * base64url-or-hex Dacar §5.3 operation payloads (what `ShareAuthority
 * .mint` and the `dacar grant --no-apply -o` output) or raw operation
 * payloads as bytes. One token seals as `dacar/sync/delta`; several as
 * one `dacar/sync/batch` message.
 *
 * @param {import("@reticulum/core").Identity} recipientIdentity
 * @param {import("@reticulum/core").Identity} senderIdentity
 * @param {(string|Uint8Array)[]} tokens
 * @param {{ timestamp?: number }} [options]
 * @returns {Promise<Uint8Array>} the paper packet bytes
 */
export async function sealPolicyPayload(
  recipientIdentity,
  senderIdentity,
  tokens,
  { timestamp } = {},
) {
  const decoded = [];
  for (const token of tokens) {
    if (token instanceof Uint8Array) {
      decoded.push(token);
    } else {
      decoded.push(decodeCap(token).toPayload());
    }
  }
  if (decoded.length === 0) {
    throw new Error("at least one policy token is required");
  }
  const title = decoded.length === 1 ? TITLE_DACAR_DELTA : TITLE_DACAR_BATCH;
  const content =
    decoded.length === 1 ? decoded[0] : MicroMsgPack.encode(decoded);
  return await seal(recipientIdentity, senderIdentity, {
    title,
    content,
    timestamp,
  });
}

/**
 * @param {Uint8Array} bytes
 * @returns {string}
 */
function bytesToHex(bytes) {
  let hex = "";
  for (const byte of bytes) hex += byte.toString(16).padStart(2, "0");
  return hex;
}
