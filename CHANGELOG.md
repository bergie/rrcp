# Changelog

## [Unreleased]

- Repository structured for multi-language reference implementations of SPEC.md, following the Dacar repository layout: canonical Python package and a JavaScript ESM port, with a C++ (microReticulum) port planned.
- Core protocol slice in both Python and JavaScript: priority grades and ordering (§2.1, §2.2), envelope wire format codec with SHA-256 payload verification (§3), and crash-safe spool directory handling with atomic-rename state transitions, expiry purging, custody moves, and seen/ replay markers (§2, §4.2, §5).
- Makefile test runner and GitHub Actions workflow running `make install && make test` across both implementations.
- Dacar-backed capability enforcement (§3.1, §5): share scopes as Dacar objects (`rrcp:sync:<share>`) with `read`/`write` relations, base64url signed-operation cap tokens, receiver-side offline verification against a keyring plus replicated CRDT policy state, and LWW revocation that beats replayed grants.
- Share index and version vectors (§6.1): ndb `sync-<share>.ndb` parse/serialize with sorted per-file entries, three-way version-vector comparison (newer / older / incomparable-conflict), local edit bumping, tombstones with 42-day garbage collection, and path traversal guards.
- sync-delta packed batch codec (§6.2 verb 3): rnews-style `#! rncp-file <len>` / `#! rncp-del` stream writer and single-pass streaming reader with exact byte framing (no escaping or Base64), per-file SHA-256 verification, and §8 path traversal guards on both directions.
- Share scanner (§6.1): share-root walking with mandatory Syncthing coexistence ignores plus configured patterns, content-hash change detection that only bumps version vectors on real edits, tombstoning of missing files, resurrection, and max_file_bytes skipping.
- Sync protocol verbs (§6.2): SyncEngine comparing remote manifests into pull/push/conflict decisions, sync-pull delta replies, and sync-delta application with `.rrcp-tmp` atomic staging, conflict-loser preservation under Syncthing-compatible `.sync-conflict-` names, verbatim adoption of incoming version vectors (receiving is not an edit), and deletions applied only when strictly newer.
- Execution dispatcher (§5): rx/ pipeline with seen/ replay deduplication, ttl expiry, mandatory Dacar authorization (cap-denied rejections), allowlisted handler dispatch with contained failures, commit markers, xferlog audit lines (timestamp peer bytes duration_ms bearer grade cmd status), and safe consumption of sneakernet-delivered malformed envelopes.
- Spool.receive() for atomic rx/ ingest by convergence layers (§4.1, §4.3).
