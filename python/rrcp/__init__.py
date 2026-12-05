"""Python implementation of the Reticulum-to-Reticulum Copy (RRCP) protocol.

Reference implementation of ``SPEC.md``. The Python package is canonical;
the JavaScript and C++ ports must stay interoperable with it.
"""

from .grades import STANDARD_GRADES, grade_key, is_eligible, is_valid_grade
from .envelope import (
    FIELD_ORDER,
    KNOWN_FLAGS,
    PROTOCOL_VERSION,
    REQUIRED_FIELDS,
    Envelope,
    EnvelopeError,
    parse,
)
from .spool import Spool, SpoolError
from .dispatcher import Dispatcher, Receipt, UnknownCommandError, ArgumentError, parse_args
from .auth import (
    CMD_OBJECT_PREFIX,
    INFRASTRUCTURE_COMMANDS,
    RELATION_EXECUTE,
    RELATION_READ,
    RELATION_WRITE,
    SYNC_OBJECT_PREFIX,
    AuthorizationError,
    ProvisionedCaps,
    ShareAuthority,
    SharePolicy,
    authorization_target,
    decode_cap,
    encode_cap,
    load_owner,
    owner_hash_from_public_key,
    parse_caps,
    required_relation,
    share_object,
)

__version__ = "0.2.0"

__all__ = [
    "STANDARD_GRADES",
    "grade_key",
    "is_eligible",
    "is_valid_grade",
    "FIELD_ORDER",
    "KNOWN_FLAGS",
    "PROTOCOL_VERSION",
    "REQUIRED_FIELDS",
    "Envelope",
    "EnvelopeError",
    "parse",
    "Spool",
    "SpoolError",
    "Dispatcher",
    "Receipt",
    "parse_args",
    "SYNC_OBJECT_PREFIX",
    "CMD_OBJECT_PREFIX",
    "INFRASTRUCTURE_COMMANDS",
    "RELATION_READ",
    "RELATION_WRITE",
    "RELATION_EXECUTE",
    "AuthorizationError",
    "ShareAuthority",
    "SharePolicy",
    "ProvisionedCaps",
    "load_owner",
    "owner_hash_from_public_key",
    "parse_caps",
    "authorization_target",
    "decode_cap",
    "encode_cap",
    "required_relation",
    "share_object",
    "__version__",
]
