// Daemon handler wiring — §6.2 verb loop over one spool.
//
// Canonical implementation: python/rrcp/cli.py `build_handlers`. The
// returned handlers enqueue reply jobs (sync-pull on manifest pulls,
// sync-delta replies and scan-changed pushes) into the local spool,
// where the transport drains them over whichever link exists —
// including the inbound link the peer opened — so a single link
// carries the full bidirectional verb flow. Reply jobs are addressed
// to the *sender of the triggering job* (its envelope `src`), so they
// work over any inbound link regardless of any configured peer.

import { Envelope } from './envelope.js'
import { RELATION_READ, RELATION_WRITE, ShareAuthority } from './auth.js'

/** One week (§3.1 ttl default for daemon-issued jobs). */
export const DEFAULT_TTL = 604800

/**
 * Wire the allowlisted §6.2 handlers to reply-job enqueueing.
 *
 * @param {import('./sync/engine.js').SyncEngine} engine
 * @param {import('./spool.js').Spool} spool
 * @param {ShareAuthority} authority must be able to mint caps for
 *        `identityHash` (this node's grants on the shared namespace)
 * @param {Uint8Array} identityHash this node's identity hash (envelope src)
 * @param {{ ttl?: number, now?: number|(() => number) }} [options]
 */
export function buildHandlers(engine, spool, authority, identityHash, options = {}) {
  const ttl = options.ttl ?? DEFAULT_TTL

  /** @returns {number} */
  function time() {
    const now = options.now
    if (now === undefined || now === null) return Math.trunc(Date.now() / 1000)
    if (typeof now === 'function') return Math.trunc(now())
    return Math.trunc(now)
  }

  /**
   * @param {string} cmd
   * @param {string} grade
   * @param {Uint8Array} payload
   * @param {string} relation
   * @param {Uint8Array} dstHash
   * @returns {Promise<void>}
   */
  async function enqueue(cmd, grade, payload, relation, dstHash) {
    const created = time()
    const envelope = new Envelope(
      {
        v: '1',
        id: randomId(),
        grade,
        src: bytesToHex(identityHash),
        dst: bytesToHex(dstHash),
        created: String(created),
        ttl: String(ttl),
        cmd,
        args: `share=${engine.index.share}`,
        cap: await authority.mint(relation, identityHash),
      },
      payload,
    )
    await spool.enqueue(envelope)
  }

  return {
    /**
     * @param {any} envelope
     * @param {Record<string, string>} _args
     */
    'sync-manifest': async (envelope, _args) => {
      const decision = await engine.receiveManifest(envelope.payload)
      const sender = hexToBytes(envelope.fields.src)
      if (decision.pull.length) {
        const pullPayload = new TextEncoder().encode(decision.pull.join('\n') + '\n')
        await enqueue('sync-pull', 'A', pullPayload, RELATION_READ, sender)
      }
      if (decision.delta.length) {
        await enqueue('sync-delta', 'G', decision.delta, RELATION_WRITE, sender)
      }
    },

    /**
     * @param {any} envelope
     * @param {Record<string, string>} _args
     */
    'sync-pull': async (envelope, _args) => {
      const paths = new TextDecoder()
        .decode(envelope.payload)
        .split('\n')
        .filter((path) => path)
      const delta = await engine.buildPullDelta(paths)
      if (delta.length) {
        await enqueue(
          'sync-delta',
          'G',
          delta,
          RELATION_WRITE,
          hexToBytes(envelope.fields.src),
        )
      }
    },

    /**
     * @param {any} envelope
     * @param {Record<string, string>} _args
     */
    'sync-delta': async (envelope, _args) => {
      await engine.applyDelta(envelope.payload)
    },
  }
}

/** @returns {string} */
function randomId() {
  return globalThis.crypto.randomUUID().replace(/-/g, '').slice(0, 8)
}

/**
 * @param {string} hex
 * @returns {Uint8Array}
 */
function hexToBytes(hex) {
  const bytes = new Uint8Array(hex.length / 2)
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  }
  return bytes
}

/**
 * @param {Uint8Array} bytes
 * @returns {string}
 */
function bytesToHex(bytes) {
  let hex = ''
  for (const byte of bytes) hex += byte.toString(16).padStart(2, '0')
  return hex
}
