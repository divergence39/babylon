"""Lookup value sent by the client: a hash of the username, never stored (ADR-009)."""

import re
from dataclasses import dataclass
from typing import Final

from babylon.auth.domain.exceptions import UsernameHashValidationError

HASHED_USERNAME_LENGTH: Final[int] = 44  # Length of a SHA-256 hash in base64 encoding

# 32 bytes encode to 43 Base64 characters plus one padding character. The 43rd
# character carries only 4 data bits: its 2 unused bits must be zero, which
# leaves a single canonical encoding per digest, so one user has one key.
# `^...$` keeps the OpenAPI pattern meaningful under Pydantic's search
# semantics, but `$` also tolerates a trailing "\n": fullmatch in the value
# object stays the authoritative check.
USERNAME_HASH_PATTERN: Final = re.compile(r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$")


@dataclass(frozen=True)
class UsernameHash:
    """Represents the lookup value the client derives from the username.

    The server only derives the stored UsernameIndex from it: the lookup value
    itself must never be stored or logged.

    Attributes:
        value (str): The hashed username value.
    """

    value: str

    def __post_init__(self) -> None:
        if not isinstance(self.value, str):
            raise UsernameHashValidationError(reason="must be a string.")

        if not USERNAME_HASH_PATTERN.fullmatch(self.value):
            raise UsernameHashValidationError(
                reason=f"must be the canonical Base64 encoding of a SHA-256 digest "
                f"({HASHED_USERNAME_LENGTH} characters, one trailing '=')."
            )
