# RRCP — Reticulum-to-Reticulum Copy

A delay-tolerant, priority-graded store-and-forward spooling and remote execution protocol for the [Reticulum](https://reticulum.network) Network Stack.

RRCP borrows the proven patterns of [UUCP](https://wikipedia.org/wiki/UUCP) (priority grades `0`/`A`/`G`/`W`, bearer-aware link policies, remote execution), [NNCP](https://www.nncpgo.org/) (self-contained spool envelopes, replay protection, sneakernet portability), and [DTN Bundle Protocol v7](https://www.rfc-editor.org/rfc/rfc9171.html) (per-envelope TTL, hop-by-hop custody, resumable transfer) and applies them to modern mesh use: file transfer, folder sync, and remote commands over intermittent bearers like LoRa, BLE, and Wi-Fi — as well as direct TCP links whenever a path happens to be up.

The full wire format, spool layout, transport, and authorization rules are specified in [`SPEC.md`](SPEC.md), the single normative document for the protocol core. Workload semantics live in normative profile documents registered in the SPEC.md §10 registry: [`profiles/file-sync.md`](profiles/file-sync.md), [`profiles/grant-sync.md`](profiles/grant-sync.md), and the draft [`profiles/content-sync.md`](profiles/content-sync.md) (feeds, web articles, weather, hazards — the retention classes of SPEC.md §2.3 in practice).

## Implementations

| Language | Path | Role |
|----------|------|------|
| Python   | [`python/`](python/) | Canonical reference implementation (`rrcpd` daemon, RNS transport) |
| JavaScript | [`javascript/`](javascript/) | Portable ESM port (browser-compatible via injectable filesystem adapters) |
| C++ | [`cpp/`](cpp/) | microReticulum-class MCU nodes (ESP32-S3) and native platforms; CMake + PlatformIO, links the Dacar C++ library |

Python is the interoperability reference: other ports ensure byte-level wire compatibility with it across grades, envelope codec, spool layout, sync index/version vectors, the sync-delta codec, and authorization.

## Current scope

All three shipped implementations cover the core protocol slice:

- Priority grades and lexicographic spool ordering (§2)
- ndb-style `.rrcp` envelope codec with SHA-256 payload verification (§3)
- Crash-safe spool directories with atomic-rename transitions, TTL expiry, custody, and replay `seen/` markers (§2, §4)
- Dacar-backed capability tokens on every envelope — no test bypass; receivers verify caps offline against a keyring plus replicated policy state, with LWW revocation (§3.1, §5)
- Folder sync as the primary workload: share manifests, version vectors, sync-pull/sync-delta verbs, conflict-name preservation, and strictly-newer-only deletions (§6, [`profiles/file-sync.md`](profiles/file-sync.md))
- Grant & policy sync as the sealed-payload workload: Dacar capability grants and revocations travel as LXMF paper messages (`cmd=lxm`, §9, [`profiles/grant-sync.md`](profiles/grant-sync.md)) over every convergence layer — including sneakernet — with the delta's own signature as the sole authority on the grant. Shipped in all three dispatchers (the C++ MCU tier builds the container on microReticulum's crypto suite)
- Execution dispatcher with allowlisted handlers and `xferlog` accounting (§5)
- RNS Link/Request/Resource convergence-layer transport (§4.1), with cross-language Python↔JavaScript and Python↔C++ interop tests
- Sneakernet convergence layer (§4.3): removable media as a bearer, no network or daemons

The repository-wide guide for two-node `rrcpd` folder sync — provisioning, Dacar namespaces, RNS interfaces, running both sides, and troubleshooting — lives in [`docs/file-sync.md`](docs/file-sync.md). The grant-sync guide — Dacar policy deltas as sealed paper jobs over the spool, published with `dacar spool publish`, dispatched by every port — lives in [`docs/grant-sync.md`](docs/grant-sync.md). The sneakernet convergence layer (§4.3) — removable media as a bearer, no network or daemons — is covered in [`docs/sneakernet.md`](docs/sneakernet.md), and the execution dispatcher and its allowlisted remote-command handlers in [`docs/remote-exec.md`](docs/remote-exec.md).

## Development

```
make install   # set up the Python and JavaScript implementations
make test      # run test suites for all three
```

The C++ port needs no install step beyond its toolchain (CMake or PlatformIO; the sibling [`dacar`](https://github.com/bergie/dacar) checkout supplies the Dacar C++ library); its native suites run via `make test-cpp` and the ESP32-S3 firmware target via `pio run -e esp32s3` in `cpp/`. See the language directories for per-implementation details. Design notes and conventions shared across ports are in [`AGENTS.md`](AGENTS.md).

## License

The specification (`SPEC.md`) and the workload profiles (`profiles/`) are dedicated to the public domain under [CC0-1.0](https://creativecommons.org/publicdomain/zero/1.0/). The reference implementations are licensed under the EUPL-1.2.
