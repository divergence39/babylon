"""Hashed-username value object identifying a user without storing the username."""

import re
from dataclasses import dataclass
from typing import Final

from babylon.auth.domain.exceptions import UsernameHashValidationError

HASHED_USERNAME_LENGTH: Final[int] = 44  # Length of a SHA-256 hash in base64 encoding

# 32 bytes encode to 43 Base64 characters plus exactly one padding character.
# Anchored because Pydantic applies it without fullmatch semantics.
USERNAME_HASH_PATTERN: Final = re.compile(r"^[A-Za-z0-9+/]{43}=$")


@dataclass(frozen=True)
class UsernameHash:
    """Represents a hashed username identifier.

    Attributes:
        value (str): The hashed username value.
    """

    value: str

    def __post_init__(self) -> None:
        if not isinstance(self.value, str):
            raise UsernameHashValidationError(reason="must be a string.")

        if not USERNAME_HASH_PATTERN.fullmatch(self.value):
            raise UsernameHashValidationError(
                reason=f"must be the Base64 encoding of a SHA-256 digest "
                f"({HASHED_USERNAME_LENGTH} characters, one trailing '=')."
            )
