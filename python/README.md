# rrcp — Python reference implementation

A Python implementation of the [RRCP](../README.md) protocol: a delay-tolerant, priority-graded store-and-forward spooling and remote execution protocol for the [Reticulum](https://reticulum.network) Network Stack.

Python is the interoperability reference for RRCP: other ports ensure byte-level wire compatibility with it across grades, the envelope codec, spool layout, sync index/version vectors, the sync-delta codec, and authorization.

## Dependencies

| Need | Choice | Why |
| ---- | ------ | --- |
| Capability tokens (§3.1, §5) | [`dacar`](https://pypi.org/project/dacar/) | Envelope `cap` fields are signed Dacar operations; receivers verify them offline |
| §4.1 transport (§4.1) | [`rns`](https://pypi.org/project/rns/) (Reticulum) | RNS Link/Request/Resource convergence layer |
| MessagePack-style envelope fields | stdlib `json`/`hashlib` | The `.rrcp` envelope codec is line-oriented with SHA-256 payload verification (§3) |
| §9 paper container interop | [`LXMF`](https://pypi.org/project/LXMF/) | Test-only extra: the sealed lxm payload byte-matches the canonical LXMF implementation |

The core protocol is standard-library only; `dacar` and `rns` are base dependencies, and `LXMF` is a test-only extra.

## Install

```bash
pip install rrcp            # the rrcpd daemon and the rrcp CLI tools
```

For development:

```bash
cd python
pip install -e .            # core + all five CLI entry points
pip install -e ".[test]"    # + the §9 LXMF byte-parity test extra
```

## Command-line tools

`pip install rrcp` provides five commands:

```bash
rrcpd --spool SPOOL --node NAME --identity ID --owner-key KEY \
      --share notes --share-root ~/notes    # spool scheduler, transport daemon, dispatcher
rrcp enqueue ...                            # enqueue envelopes into a spool (all grades)
rrcp-gateway ...                            # serve a spool over an RNS interface for headless nodes
rrcp-provision ...                          # §9.4 provisioning: anchors + cap-sail bootstrap
rrcp-sneakernet ...                         # §4.3 sneakernet export/import (removable media)
```

The repository-wide guides — two-node `rrcpd` folder sync (provisioning, Dacar namespaces, RNS interfaces, troubleshooting), grant sync as sealed paper jobs, remote execution, and the sneakernet layer — live in [`docs/`](../docs/) at the repository root.

## Layout

```
rrcp/
  grades.py       §2    priority grades (0/A/G/W) and lexicographic spool ordering
  envelope.py     §3    ndb-style .rrcp envelope codec + SHA-256 payload verification
  auth.py         §3.1, §5  Dacar capability verification (offline, with revocation)
  spool.py        §2, §4    crash-safe spool: atomic-rename transitions, TTL expiry,
                        replay seen/ markers
  custody.py      §4    hop-by-hop custody (CCS) and custody reports
  dispatcher.py   §5    execution dispatcher with allowlisted handlers + xferlog
  sync/           §6    folder sync:
    index.py            share manifests + version vectors
    delta.py            sync-delta codec
    engine.py           sync-pull/sync-delta engine, conflict-name preservation,
                        strictly-newer-only deletions
    scanner.py          local directory scanning (ignore rules, mtimes)
    fields.py           envelope field helpers
  paper.py        §9    sealed LXMF paper container (cmd=lxm grant sync)
  commands/
    lxm.py              cmd=lxm handlers: unseal, verify, apply Dacar grant deltas
    rss.py              RSS-fetch command
  transport.py    §4.1  RNS Link/Request/Resource convergence layer (stamps on by
                        default; --no-stamps opts out)
  sneakernet.py   §4.3  sneakernet convergence layer
  provisioning.py §9.4  multi-anchor, fail-closed SharePolicy bootstrap
  cli.py                the rrcpd daemon entry point
  enqueue.py            the rcp enqueue client
  gateway.py            the rrcp-gateway headless server
  provision.py          the rrcp-provision bootstrap tool
tests/            unittest smoketests for every module (incl. cross-language
                  Python↔JavaScript interop)
```

## Tests

Pure stdlib `unittest` (no `pytest` dependency):

```bash
cd python
python -m unittest discover tests -v
```
