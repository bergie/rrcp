"""Subprocess node for transport integration tests.

Runs the peer RRCP node (node B) in its own process — RNS keeps process-global
transport state, so a second full Reticulum cannot live in the test process.
Provisioned with the same share owner keyset and salt as the parent node, it
announces its transport destination, then ingests and dispatches inbound jobs
against its local share. Progress is reported via files so the parent can
assert on outcomes without IPC.
"""

import os
import sys
import time

import RNS

from rrcp import Dispatcher, SharePolicy, Spool, load_owner
from rrcp.sync.engine import SyncEngine
from rrcp.sync.index import SyncIndex
from rrcp.transport import Transport


def main():
    (
        cfg_dir,
        spool_root,
        share_root,
        identity_file,
        owner_key_file,
        salt_hex,
        ready_file,
        log_file,
        events_file,
    ) = sys.argv[1:10]

    RNS.Reticulum(cfg_dir)
    if not os.path.exists(identity_file):
        RNS.Identity().to_file(identity_file)
    identity = RNS.Identity.from_file(identity_file)
    spool = Spool(spool_root)

    owner_identity, owner_hash = load_owner(owner_key_file)
    policy = SharePolicy(
        owner_hash,
        salt=bytes.fromhex(salt_hex),
        owner_public_key=owner_identity.sig_pub_bytes,
    )

    index = SyncIndex(share="notes", root=share_root, node="nodeb")
    engine = SyncEngine(index, share_root)

    def sync_delta(envelope, args, context=None):
        result = engine.apply_delta(envelope.payload)
        with open(log_file, "a") as handle:
            handle.write("delta written=%s deleted=%s\n" % (result.written, result.deleted))

    def sync_manifest(envelope, args, context=None):
        decision = engine.receive_manifest(envelope.payload)
        with open(log_file, "a") as handle:
            handle.write(
                "manifest pull=%s conflicts=%s delta=%d\n"
                % (decision.pull, decision.conflicts, len(decision.delta))
            )

    dispatcher = Dispatcher(
        spool, policy, {"sync-delta": sync_delta, "sync-manifest": sync_manifest}
    )
    transport = Transport(identity, spool, dispatcher, stamps=False)
    with open(ready_file, "w") as handle:
        handle.write(f"{transport.destination_hash.hex()} {identity.hash.hex()}")

    # Announce periodically: announces are only propagated to interfaces
    # connected at announce time, and the test peer may start later.
    deadline = time.time() + 120
    next_announce = 0.0
    next_dump = 0.0
    while time.time() < deadline:
        if time.monotonic() >= next_announce:
            transport.announce()
            next_announce = time.monotonic() + 5
        if time.monotonic() >= next_dump:
            with open(events_file, "w") as handle:
                for event in transport.events:
                    kind, detail = event
                    handle.write("%s %s\n" % (kind, detail))
            next_dump = time.monotonic() + 1
        time.sleep(0.2)


if __name__ == "__main__":
    main()
