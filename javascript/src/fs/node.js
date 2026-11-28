// Injectable filesystem adapters — isomorphic-git style.
//
// Everything in this package that touches a filesystem (spool, scanner,
// sync engine) goes through this contract instead of importing
// `node:fs` directly, so the same code runs in a browser against an
// OPFS/LightningFS-style adapter.

/**
 * Minimal async filesystem contract required by RRCP.
 *
 * `rename()` MUST be atomic within the adapter (POSIX rename semantics);
 * browser adapters backed by OPFS or an in-memory overlay with durable
 * flush satisfy this. `sync()` is an optional durability barrier —
 * adapters without fsync simply omit it, and callers treat it as a no-op.
 *
 * @typedef {Object} FS
 * @property {(path: string, options?: {recursive?: boolean}) => Promise<void>} mkdir
 * @property {(path: string) => Promise<string[]>} readdir
 * @property {(path: string) => Promise<Uint8Array>} readFile
 * @property {(path: string, data: Uint8Array) => Promise<void>} writeFile
 * @property {(path: string, data: Uint8Array) => Promise<void>} appendFile
 * @property {(path: string) => Promise<{ isDirectory(): boolean, size: number, mtimeMs?: number }>} stat
 * @property {(path: string) => Promise<void>} unlink
 * @property {(from: string, to: string) => Promise<void>} rename
 * @property {(path: string) => Promise<void>} [sync]
 * @property {(path: string) => Promise<import('node:fs').Stats>} [lstat]
 *        like `stat` but never following symlinks; used to exclude
 *        symlinks from share scans (§8). Optional — adapters whose
 *        storage cannot express symlinks (OPFS, in-memory) omit it.
 * @property {(path: string) => Promise<string>} [realpath]
 *        resolve a path's symlinks; used to keep write/delete targets
 *        inside the share root (§8). Optional for the same reason.
 */

import * as fsPromises from "node:fs/promises";

/**
 * Node.js / Deno / Bun adapter backed by `node:fs/promises`.
 *
 * @type {FS}
 */
export const nodeFs = {
  async mkdir(path, options) {
    await fsPromises.mkdir(path, options);
  },
  async readdir(path) {
    return fsPromises.readdir(path);
  },
  async readFile(path) {
    return fsPromises.readFile(path);
  },
  async writeFile(path, data) {
    await fsPromises.writeFile(path, data);
  },
  async appendFile(path, data) {
    await fsPromises.appendFile(path, data);
  },
  async stat(path) {
    return fsPromises.stat(path);
  },
  async unlink(path) {
    await fsPromises.unlink(path);
  },
  async rename(from, to) {
    await fsPromises.rename(from, to);
  },
  async sync(path) {
    const handle = await fsPromises.open(path, "r");
    try {
      await handle.sync();
    } finally {
      await handle.close();
    }
  },
  async lstat(path) {
    return fsPromises.lstat(path);
  },
  async realpath(path) {
    return fsPromises.realpath(path);
  },
};
