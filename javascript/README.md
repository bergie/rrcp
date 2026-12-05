# `@reticulum/rrcp` — JavaScript implementation

A JavaScript implementation of the [RRCP](../README.md) protocol: a delay-tolerant, priority-graded store-and-forward spooling and remote execution protocol for the [Reticulum](https://reticulum.network) Network Stack.

This is a modern ES-module package with JSDoc type annotations. It stays browser-portable in the spirit of isomorphic-git: all filesystem access goes through an injectable filesystem adapter (under `src/fs/`, Node adapter first), so the sync engine, spool, and envelope codec run unchanged in a browser.

## Dependencies

| Need | Choice | Why |
| ---- | ------ | --- |
| RNS transport (§4.1) | [`@reticulum/core`](https://www.npmjs.com/package/@reticulum/core) | `Destination`/`Link`/`Resource` — the canonical reticulum-js stack |
| Capability tokens (§3.1, §5) | [`@reticulum/dacar`](https://www.npmjs.com/package/@reticulum/dacar) | Envelope `cap` fields are signed Dacar operations; receivers verify them offline |
| SHA-256 (§3) | in-tree `src/sha256.js` | Synchronous hashing for the wire codec, verified against the Node crypto oracle in tests; core exports no hash helper and its Dacar port hashes asynchronously (Web Crypto) |
| Filesystem | [`@reticulum/node`](https://www.npmjs.com/package/@reticulum/node) + injectable adapters | Node adapter first; browsers supply their own |
| §9 paper container interop | [`@reticulum/lxmf`](https://www.npmjs.com/package/@reticulum/lxmf) | Dev-only: the sealed lxm payload byte-matches the canonical LXMF implementation |

## Install

```bash
npm install @reticulum/rrcp
```

## Command-line tools

The package ships four executables (same roles as the Python port):

```bash
rrcpd --spool SPOOL --node NAME --identity ID --owner-key KEY \
      --share notes --share-root ~/notes    # spool scheduler, transport daemon, dispatcher
rrcp enqueue ...                            # enqueue envelopes into a spool (all grades)
rrcp-gateway ...                            # serve a spool over an RNS interface for headless nodes
rrcp-provision ...                          # §9.4 provisioning: anchors + cap-sail bootstrap
```

The repository-wide guides — two-node `rrcpd` folder sync (provisioning, Dacar namespaces, RNS interfaces, troubleshooting), grant sync as sealed paper jobs, remote execution, and the sneakernet layer — live in [`docs/`](../docs/) at the repository root.

## Layout

```
src/
  grades.js       §2    priority grades (0/A/G/W) and lexicographic spool ordering
  envelope.js     §3    ndb-style .rrcp envelope codec + SHA-256 payload verification
  sha256.js       §3    in-tree synchronous SHA-256 (Node crypto oracle-tested)
  auth.js         §3.1, §5  Dacar capability verification (offline, with revocation)
  spool.js        §2, §4    crash-safe spool: atomic-rename transitions, TTL expiry,
                        replay seen/ markers
  custody.js      §4    hop-by-hop custody (CCS) and custody reports
  dispatcher.js   §5    execution dispatcher with allowlisted handlers + xferlog
  sync/           §6    folder sync:
    index.js            share manifests + version vectors
    delta.js            sync-delta codec
    engine.js           sync-pull/sync-delta engine, conflict-name preservation,
                        strictly-newer-only deletions
    scanner.js          local directory scanning (ignore rules, mtimes)
    fields.js           envelope field helpers
  paper.js        §9    sealed LXMF paper container (cmd=lxm grant sync)
  commands/
    lxm.js              cmd=lxm handlers: unseal, verify, apply Dacar grant deltas
    rss.js              RSS-fetch command
  transport.js    §4.1  RNS Link/Request/Resource convergence layer (stamps on by
                        default; no-stamps opts out); concurrent drains coalesce
  sneakernet.js   §4.3  sneakernet convergence layer
  provisioning.js §9.4  multi-anchor, fail-closed SharePolicy bootstrap
  fs/node.js            Node filesystem adapter (browsers inject their own)
  cli/                  shared CLI plumbing (args, identity, interfaces, shares)
  index.js              public API
bin/                    the four executables
test/                   node:test smoketests for every module (incl. cross-language
                        Python↔JavaScript interop)
```

## Tests

Tests use [`node:test`](https://nodejs.org/api/test.html):

```bash
npm test
```
