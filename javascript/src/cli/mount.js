// One §6 named share wired into a daemon or gateway: its sync engine and
// the cap authority used to mint (or replay provisioned) tokens for it.
//
// Node-side only; mirrors python/rrcp/cli.py `ShareMount`.

import { ProvisionedCaps, ShareAuthority } from "../auth.js";

export class ShareMount {
  /**
   * @param {SyncEngine} engine
   * @param {ShareAuthority|ProvisionedCaps} authority
   * @param {Uint8Array|null} [peer]
   */
  constructor(engine, authority, peer = null) {
    this.engine = engine;
    this.authority = authority;
    this.peer = peer;
  }

  /** @returns {string} */
  get share() {
    return this.engine.index.share;
  }
}
