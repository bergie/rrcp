# RRCP: Reticulum-to-Reticulum Copy

A delay-tolerant, priority-graded store-and-forward spooling and remote execution protocol for the [Reticulum](https://reticulum.network) Network Stack.

RRCP borrows patterns from [UUCP](https://wikipedia.org/wiki/UUCP), [NNCP](https://www.nncpgo.org/), and [DTN Bundle Protocol v7](https://www.rfc-editor.org/rfc/rfc9171.html). From UUCP it takes priority grades `0`, `A`, `G`, and `W`, bearer-aware link policies, and remote execution. From NNCP it takes self-contained spool envelopes, replay protection, and sneakernet portability. From DTN Bundle Protocol v7 it takes per-envelope TTL, hop-by-hop custody, and resumable transfer. RRCP applies these patterns to mesh use: file transfer, folder sync, and remote commands. Bearers are intermittent links like LoRa, BLE, and Wi-Fi. Direct TCP links work whenever a path is up.

[`SPEC.md`](SPEC.md) specifies the full wire format, spool layout, transport, and authorization rules. It is the single normative document for the protocol core. Workload semantics live in normative profile documents in the SPEC.md §10 registry. The file-sync profile ([`profiles/file-sync.md`](profiles/file-sync.md)) and the grant-sync profile ([`profiles/grant-sync.md`](profiles/grant-sync.md)) are registered. The draft content-sync profile ([`profiles/content-sync.md`](profiles/content-sync.md)) covers feeds, web articles, weather, and hazards. Its retention classes apply the SPEC.md §2.3 rules.

## Implementations

| Language | Path | Role |
|----------|------|------|
| Python   | [`python/`](python/) | Canonical reference implementation (`rrcpd` daemon, RNS transport) |
| JavaScript | [`javascript/`](javascript/) | Portable ESM port (runs in browsers through injectable filesystem adapters) |
| C++ | [`cpp/`](cpp/) | microReticulum-class MCU nodes (ESP32-S3) and native platforms. Uses CMake or PlatformIO and links the Dacar C++ library |

Python is the interoperability reference. Other ports ensure byte-level wire compatibility with it across grades, envelope codec, spool layout, sync index and version vectors, the sync-delta codec, and authorization.

## Current scope

All three shipped implementations cover the core protocol slice:

- Priority grades and lexicographic spool ordering (§2)
- ndb-style `.rrcp` envelope codec with SHA-256 payload verification (§3)
- Crash-safe spool directories with atomic-rename transitions, TTL expiry, custody, and replay `seen/` markers (§2, §4)
- Dacar capability tokens on every envelope. There is no test bypass. Receivers verify caps offline against a keyring and replicated policy state. Revocation is last write wins (§3.1, §5)
- Folder sync as the primary workload: share manifests, version vectors, the sync-pull and sync-delta verbs, conflict-name preservation, and strictly-newer-only deletions (§6, [`profiles/file-sync.md`](profiles/file-sync.md))
- Grant and policy sync as the sealed-payload workload: Dacar capability grants and revocations travel as LXMF paper messages (`cmd=lxm`, §9, [`profiles/grant-sync.md`](profiles/grant-sync.md)) over every convergence layer, including sneakernet. The delta signature is the only authority on the grant. All three dispatchers ship this profile. The C++ MCU tier builds the container on the microReticulum crypto suite
- Execution dispatcher with allowlisted handlers and `xferlog` accounting (§5)
- RNS Link, Request, and Resource convergence-layer transport (§4.1). Cross-language interop tests run between Python and JavaScript, and between Python and C++
- Sneakernet convergence layer (§4.3): removable media as a bearer, no network or daemons

The two-node `rrcpd` folder sync guide lives in [`docs/file-sync.md`](docs/file-sync.md). It covers provisioning, Dacar namespaces, RNS interfaces, both daemon sides, and troubleshooting. The grant-sync guide lives in [`docs/grant-sync.md`](docs/grant-sync.md). It covers Dacar policy deltas as sealed paper jobs over the spool. You publish them with `dacar spool publish`. Every port dispatches them. The sneakernet guide [`docs/sneakernet.md`](docs/sneakernet.md) covers the §4.3 convergence layer. That layer uses removable media as a bearer. It needs no network and no daemons. The remote-exec guide [`docs/remote-exec.md`](docs/remote-exec.md) covers the execution dispatcher and its allowlisted remote-command handlers.

## Development

```
make install   # set up the Python and JavaScript implementations
make test      # run test suites for all three
```

The C++ port needs no install step beyond its toolchain. The toolchain is CMake or PlatformIO. The sibling [`dacar`](https://github.com/bergie/dacar) checkout supplies the Dacar C++ library. Run the native suites with `make test-cpp`. Build the ESP32-S3 firmware target with `pio run -e esp32s3` in `cpp/`. See the language directories for per-implementation details. Design notes and conventions that all ports share are in [`AGENTS.md`](AGENTS.md).

## License

The specification (`SPEC.md`) and the workload profiles (`profiles/`) are dedicated to the public domain under [CC0-1.0](https://creativecommons.org/publicdomain/zero/1.0/). The reference implementations are licensed under the EUPL-1.2.
