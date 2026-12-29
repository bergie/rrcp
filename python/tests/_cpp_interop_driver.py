"""Python-to-C++ interop driver — runs the Reticulum flow in its own
process (RNS.Reticulum is a process-global singleton; the unittest parent
never initializes RNS, mirroring the _rrcp_node isolation pattern).

Exits 0 when the C++ node converged the folder; non-zero otherwise.
"""

import os
import subprocess
import sys
import tempfile
import time

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(REPO_ROOT, "python"))

import RNS  # noqa: E402

from rrcp import (  # noqa: E402
    Dispatcher,
    Envelope,
    RELATION_WRITE,
    ShareAuthority,
    SharePolicy,
    Spool,
)
from rrcp.sync.engine import SyncEngine  # noqa: E402
from rrcp.sync.index import SyncIndex  # noqa: E402
from rrcp.transport import Transport  # noqa: E402

SALT = bytes(range(32))
T0 = 1795679000
NOW = T0 + 60
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CPP_NODE = os.path.join(REPO_ROOT, "cpp", "build", "test", "rrcp_node")


def _free_udp_ports():
    import socket

    ports = []
    socks = []
    for _ in range(2):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        ports.append(sock.getsockname()[1])
        socks.append(sock)
    for sock in socks:
        sock.close()
    return ports


def main():
    if not (os.path.isfile(CPP_NODE) and os.access(CPP_NODE, os.X_OK)):
        print("SKIP: cpp/build/test/rrcp_node not built")
        return 77

    python_port, node_port = _free_udp_ports()
    cfg = tempfile.mkdtemp(prefix="rrcp-rns-udp-")
    with open(os.path.join(cfg, "config"), "w") as handle:
        handle.write(
            "[reticulum]\nenable_transport = False\nshare_instance = No\n\n[interfaces]\n\n"
            "  [[UDP]]\n"
            "    type = UDPInterface\n"
            "    interface_enabled = True\n"
            "    listen_ip = 127.0.0.1\n"
            f"    listen_port = {python_port}\n"
            "    forward_ip = 127.0.0.1\n"
            f"    forward_port = {node_port}\n"
        )

    base = tempfile.mkdtemp(prefix="rrcp-cpp-interop-")
    os.makedirs(os.path.join(base, "share-a"))
    os.makedirs(os.path.join(base, "share-b"))
    ready_file = os.path.join(base, "node.peer")
    report_file = os.path.join(base, "node.log")

    # shared provisioning: one share owner (an RNS identity file, the
    # format the dacar CLI manages), one namespace salt — the C++ node
    # verifies caps against this owner's pinned public key
    owner_identity = RNS.Identity()
    owner_hash = owner_identity.hash
    owner_identity.to_file(os.path.join(base, "owner.identity"))
    owner_private = owner_identity.get_private_key()
    owner_full_pub = owner_identity.get_public_key()

    # -- spawn the C++ node (second Reticulum stack) ----------------------
    child = subprocess.Popen(
        [
            CPP_NODE,
            str(node_port),
            str(python_port),
            os.path.join(base, "spool-b"),
            os.path.join(base, "share-b"),
            "nodeb",
            owner_private[32:].hex(),
            owner_full_pub.hex(),
            SALT.hex(),
            ready_file,
            report_file,
            "180",
            str(NOW),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    try:
        if not _await(lambda: os.path.exists(ready_file), timeout=45):
            print("FAIL: C++ node never signalled readiness")
            return 1
        with open(ready_file) as handle:
            peer_hash = bytes.fromhex(handle.read().split()[0])

        # -- node A provisioning ------------------------------------------
        RNS.Reticulum(cfg)
        identity_a = RNS.Identity()
        spool = Spool(os.path.join(base, "spool-a"))
        policy = SharePolicy(
            owner_hash, salt=SALT, owner_public_key=owner_identity.sig_pub_bytes
        )
        share_a = os.path.join(base, "share-a")
        index = SyncIndex(share="notes", root=share_a, node="nodea")
        engine = SyncEngine(index, share_a)
        manifests_seen = []
        dispatcher = Dispatcher(
            spool,
            policy,
            {"sync-manifest": lambda env_, args: manifests_seen.append(env_)},
            now=NOW,
        )
        transport = Transport(identity_a, spool, dispatcher, stamps=False, now=NOW)

        # -- local edit, scan, enqueue both wire paths ---------------------
        note = os.path.join(share_a, "gear", "anchor-watch.md")
        os.makedirs(os.path.dirname(note), exist_ok=True)
        content = b"# Anchor watch\n\n" + b"prose lines make this delta bulk-sized. " * 40
        with open(note, "wb") as handle:
            handle.write(content)
        os.utime(note, (T0, T0))
        engine.scan()
        assert index.entries["gear/anchor-watch.md"].ver == {"nodea": 1}

        authority = ShareAuthority("notes", owner_identity, salt=SALT)
        cap = authority.mint(RELATION_WRITE, identity_a.hash)
        src = identity_a.hash.hex()
        common = {
            "v": "1",
            "grade": "A",
            "src": src,
            "dst": peer_hash.hex(),
            "created": str(NOW),
            "ttl": "3628800",
            "cap": cap,
        }
        manifest = Envelope(
            {**common, "id": "00000001", "cmd": "sync-manifest", "args": "share=notes"},
            engine.manifest_payload(),
        )
        delta = Envelope(
            {**common, "id": "00000002", "cmd": "sync-delta", "args": "share=notes"},
            engine.build_pull_delta(["gear/anchor-watch.md"]),
        )
        spool.enqueue(manifest)
        spool.enqueue(delta)
        assert len(spool.jobs("tx")) == 2

        # -- discover, connect, drain --------------------------------------
        assert _await(
            lambda: RNS.Transport.has_path(peer_hash), timeout=90
        ), "no path to peer learned from announce"
        transport.connect(peer_hash)

        # The RNS link callbacks no longer drain (they run on RNS's packet
        # thread and must never block); pump the drain here like the daemon
        # loop does.
        def pump_drain():
            for link in list(transport.links):
                transport.drain(link)
            return not spool.jobs("tx")

        assert _await(pump_drain, timeout=45), "spool never drained"
        assert transport.events[-1][:2] == ("sent", "00000002"), transport.events

        # -- verify the C++ node applied the sync --------------------------
        received = os.path.join(base, "share-b", "gear", "anchor-watch.md")
        assert _await(
            lambda: os.path.exists(received), timeout=45
        ), "peer share never received the synced file"
        with open(received, "rb") as handle:
            assert handle.read() == content, "the node's share copy diverged"
        assert _await(
            lambda: os.path.exists(report_file)
            and "manifest" in open(report_file).read()
            and "delta" in open(report_file).read(),
            timeout=15,
        ), "C++ node dispatcher log missing both verb records"
        with open(report_file) as handle:
            log_text = handle.read()
        assert "delta written=['gear/anchor-watch.md']" in log_text, log_text
        # both jobs were committed: seen markers and xferlog recorded
        assert len(os.listdir(os.path.join(base, "spool-b", "seen"))) == 2, "seen markers missing"
        with open(os.path.join(base, "spool-b", "state", "xferlog")) as handle:
            lines = handle.read().strip().split("\n")
        assert len(lines) == 2, lines
        assert all(line.endswith("delivered") for line in lines), lines
        print("PASS: python-to-cpp folder sync converged over RNS")
        return 0
    finally:
        child.terminate()
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()


def _await(condition, timeout=45, interval=0.2):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if condition():
            return True
        time.sleep(interval)
    return False


if __name__ == "__main__":
    sys.exit(main())
