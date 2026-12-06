# RRCP Workload Profile: Bidirectional Folder Sync (`sync-*`)

- **Profile version:** 1.0.0
- **Status:** Working Specification
- **Registry reference:** SPEC.md §10 (shipped profile)
- **License:** CC0 1.0 Universal (Public Domain Dedication)

Folder Sync is RRCP's foundational workload profile, synchronizing named directory shares (e.g. `share=notes`, `share=rngit-lilleoe`) across nodes using flat sorted manifests, per-node version vectors, and atomic file replacement. It targets Markdown notes, rngit working trees, and configuration directories across embedded devices (ESP32-S3 / T-Deck Max), mobile hosts, and always-on smart-hosts without requiring continuous connectivity or heavy CRDT runtimes.

This document is normative. The protocol core it builds on — spool, envelope wire format, transport, dispatcher — is specified in `SPEC.md` §2–§5; operator setup instructions live in `docs/file-sync.md`.

## Profile registration

| Field | Value |
|-------|-------|
| Commands | `sync-manifest`, `sync-pull`, `sync-delta` |
| Payload format | Profile-owned: sorted index lines / path lists / `#! rncp-file` streams (below); RRCP treats them as opaque |
| Grade mapping | `sync-manifest` / `sync-pull` → `A` (priority); `sync-delta` → `G` (normal) |
| Dacar scopes | `rrcp:sync:<share>` with `read` (pulls, manifests) and `write` (manifests, deltas) relations |
| Rejection vocabulary | `handler-error` (§5), plus unknown-share rejection (below) |

## 6.1 Share Configuration & Index (`/sys/spool/rrcp/state/sync-<share>.ndb`)

Each synced share maintains a plain-text ndb index sorted lexicographically by relative path:

```text
share=notes
root=/notes
node=tdeck
seq=42
max_file_bytes=65536
ignore=.* *.tmp *.sync-conflict-*

path=gear/anchor-watch.md sha256=9a1f... mtime=1795679000 size=1420 ver=tdeck:12,lilleoe:8 deleted=0
path=logbook/2026-11-26.md sha256=3c8b... mtime=1795679410 size=2890 ver=tdeck:13,lilleoe:8 deleted=0
```

- **Version Vectors (`ver`):** Comma-separated `<node>:<counter>` pairs tracking causal edit history per file.
- **Tombstones (`deleted=1`):** Deleted files remain in the index with `deleted=1` and an incremented version counter for 42 days (3,628,800 s) so offline nodes propagate deletions reliably before garbage collection.
- **Host Coexistence (Syncthing / Obsidian):** Outbound scanners MUST ignore `.syncthing.*.tmp`, `.stfolder`, and `.stversions`. Inbound writers MUST stage files to `<root>/.rrcp-tmp/<id>` and execute atomic `rename()` so external watchers never observe partial files.

## 6.2 Sync Protocol Verbs (`cmd`)

1. **`sync-manifest` (Grade A — State Exchange):** Sent when a node detects local edits or requests synchronization. Payload contains the sender's sorted index lines (`path`, `sha256`, `size`, `ver`, `deleted`). The receiver compares each incoming entry's `ver` vector against its local index:
   - **Remote strictly newer:** Receiver adds `path` to a pull list.
   - **Local strictly newer:** Receiver queues `path` into an outbound `sync-delta` batch.
   - **Concurrent modification** (incomparable version vectors): Receiver flags a conflict! If a newer version arrives, the loser is preserved atomically using Syncthing-compatible naming:

     ```text
     <stem>.sync-conflict-<YYYYMMDD>-<HHMMSS>-<node>.<ext>
     ```

2. **`sync-pull` (Grade A — Request Specific Files):** Sent in response to `sync-manifest` when the receiver needs missing or updated files. Payload is a newline-delimited list of relative `path` entries.
3. **`sync-delta` (Grade G — Packed File Batch):** Carries one or more updated files and deletion tombstones in a single `rnews`-inspired binary/text stream so dozens of small Markdown notes transfer in one Reticulum Resource:

   ```text
   #! rncp-file 1420 path=gear/anchor-watch.md sha256=9a1f... mtime=1795679000 ver=tdeck:12,lilleoe:8
   <1420 raw bytes of gear/anchor-watch.md>
   #! rncp-del path=old-draft.md mtime=1795679500 ver=tdeck:14,lilleoe:8
   ```

   Because every `#! rncp-file <byte-length>` header declares exact payload byte length, the receiver parses and extracts files in a single streaming pass with zero escaping or Base64 overhead, verifying each file's `sha256` before atomic `rename()` into `<root>/<path>`.

## Profile Security & Resource Bounds

The sync-specific members of SPEC.md §8, normative for this profile:

- **Path Traversal Guard:** `sync-delta` handlers MUST reject any path starting with `/`, containing `..` path segments, or resolving outside the share's configured root after symlink resolution.
- **Dacar Scope Enforcement:** A Dacar capability token for folder sync MUST specify both the share name and permitted direction (e.g. `scope=rrcp:sync:notes:rw` vs. `scope=rrcp:sync:books:ro`). Read-only shares MUST reject incoming `sync-delta` writes. Handlers MUST reject jobs whose `share` arg names a share the node does not mount.
- **ESP32-S3 Memory Footprint:** Streaming `#! rncp-file <bytes>` extraction requires only a 512-byte line buffer and a 1,024-byte copy buffer, enabling multi-megabyte folder syncs on microcontrollers with less than 64 KiB free heap.
