"""Shared test provisioning: deterministic RNS identities for owners.

Owner credentials are full RNS identities (the dacar CLI convention):
the identity hash is the Dacar issuer/trust-anchor hash, the Ed25519
half signs grants.
"""

import RNS


def make_owner(seed=bytes(range(64))):
    """Return ``(identity, owner_hash)`` from deterministic key material."""
    identity = RNS.Identity(create_keys=False)
    identity.load_private_key(seed)
    return identity, identity.hash
