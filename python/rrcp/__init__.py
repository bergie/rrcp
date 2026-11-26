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
    RELATION_READ,
    RELATION_WRITE,
    SYNC_OBJECT_PREFIX,
    AuthorizationError,
    ShareAuthority,
    SharePolicy,
    decode_cap,
    encode_cap,
    required_relation,
    share_object,
)

__version__ = "0.1.0"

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
    "RELATION_READ",
    "RELATION_WRITE",
    "AuthorizationError",
    "ShareAuthority",
    "SharePolicy",
    "decode_cap",
    "encode_cap",
    "required_relation",
    "share_object",
    "__version__",
]
