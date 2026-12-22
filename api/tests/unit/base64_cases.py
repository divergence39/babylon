"""Values for whatever holds 32 bytes encoded in Base64.

The value objects and the request schemas both enforce this format, so both are
tested against the same cases. The format has its own tests, on the shared pattern:
these cases only find a class or a field that does not apply it in full.
"""

import base64

import pytest

VALID_BASE64 = base64.b64encode(bytes(range(32))).decode()

# The format that keys and verifiers had before ADR-010.
ARGON2ID_PHC_STRING = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$YQ"

SAMPLE_MALFORMED_BASE64 = [
    # A check that runs only on a value that is not empty would accept it.
    pytest.param("", id="empty"),
    # It has the right length and alphabet and decodes to 32 bytes: only the shared
    # pattern refuses it.
    pytest.param(VALID_BASE64[:-2] + "9=", id="non-canonical"),
    # The `$` of the pattern accepts it: only fullmatch or a maximum length refuses it.
    pytest.param(VALID_BASE64 + "\n", id="trailing-newline"),
]
