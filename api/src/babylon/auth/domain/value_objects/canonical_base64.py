"""Canonical Base64 format of the 32-byte values exchanged for authentication."""

import re
from typing import Final

BASE64_32_BYTES_LENGTH: Final[int] = 44

# 32 bytes encode to 43 Base64 characters plus one padding character. The 43rd
# character carries only 4 data bits: its 2 unused bits must be zero, which
# leaves a single canonical encoding per value. `^...$` keeps the OpenAPI
# pattern meaningful under Pydantic's search semantics, but `$` also tolerates
# a trailing "\n": fullmatch in the value objects stays the authoritative check.
CANONICAL_BASE64_32_BYTES_PATTERN: Final = re.compile(
    r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$"
)
