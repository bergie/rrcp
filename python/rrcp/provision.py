"""``rrcp-provision`` — bootstrap RRCP-specific provisioning material.

Only the pieces RRCP itself owns live here; the Dacar authorization
plane is managed by the ``dacar`` CLI it ships with:

* node identities — ``rrcp-provision identity``
* the share owner identity — ``rrcp-provision owner`` (an RNS identity,
  the same format the dacar CLI manages)
* namespace salt — ``dacar init --salt`` / ``dacar salt new``
* grant minting, policy distribution, evaluation — ``dacar grant``,
  ``dacar apply``, ``dacar check``

Subcommands:

* ``identity [FILE]`` — create an RNS identity file (if missing) and
  print the identity hash plus the node's ``rrcp.transport`` destination
  hash. The destination hash is what remote nodes use as their ``--peer``
  value, so both sides can be wired up before either daemon ever boots.
* ``owner [FILE]`` — create the share-owner RNS identity (if missing)
  and print its hash: the Dacar trust anchor / issuer hash receivers
  pin. Its Ed25519 half signs grants; the private key stays with the
  owner (or every node, in the shared-key provisioning).

Both subcommands are idempotent — an existing file is loaded and its
hashes re-printed rather than regenerated, so re-running a provisioning
script never rotates keys by accident.
"""

import argparse
import os
import sys

#: Default RNS app aspects of the transport CLA (rrcp.transport.Transport).
TRANSPORT_APP_NAME = "rrcp"
TRANSPORT_ASPECT = "transport"


def build_parser():
    parser = argparse.ArgumentParser(
        prog="rrcp-provision",
        description="Bootstrap RRCP identities (Dacar material via the dacar CLI)",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    identity = subparsers.add_parser(
        "identity", help="create (or inspect) a node RNS identity file"
    )
    identity.add_argument(
        "file", nargs="?", default="identity", help="identity file path"
    )

    owner = subparsers.add_parser(
        "owner", help="create (or inspect) the share-owner RNS identity file"
    )
    owner.add_argument(
        "file", nargs="?", default="owner.identity", help="identity file path"
    )

    return parser


def _load_or_create_identity(file, what):
    """Create an RNS identity file when missing; return (identity, created)."""
    import RNS

    if os.path.exists(file):
        identity = RNS.Identity.from_file(file)
        if identity is None or identity.sig_prv is None:
            raise ValueError(f"not a loadable RNS identity with a signing key: {file}")
        return identity, False
    identity = RNS.Identity()
    identity.to_file(file)
    print(f"created {what} identity file {file}", file=sys.stderr)
    return identity, True


def provision_identity(file):
    """Create the node identity when missing; print both useful hashes."""
    import RNS

    identity, _ = _load_or_create_identity(file, "node")
    destination_hash = RNS.Destination.hash_from_name_and_identity(
        f"{TRANSPORT_APP_NAME}.{TRANSPORT_ASPECT}", identity
    )
    print(f"identity: {identity.hash.hex()}")
    print(f"destination: {destination_hash.hex()}  # use as --peer on remote nodes")
    return identity


def provision_owner(file):
    """Create the owner identity when missing; print the trust-anchor hash."""
    identity, _ = _load_or_create_identity(file, "owner")
    print(f"owner: {identity.hash.hex()}  # Dacar trust anchor / issuer hash")
    print("grants: mint with the dacar CLI, e.g. dacar grant <peer-hash> write rrcp:sync:<share> --no-apply -o grant.hex")
    return identity


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "identity":
            provision_identity(args.file)
        elif args.command == "owner":
            provision_owner(args.file)
    except ValueError as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    sys.exit(main())
