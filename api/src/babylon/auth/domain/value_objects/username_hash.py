"""Hashed-username value object identifying a user without storing the username."""

from dataclasses import dataclass
from typing import Final

from babylon.auth.domain.exceptions import UsernameHashValidationError

HASHED_USERNAME_LENGTH: Final[int] = 44  # Length of a SHA-256 hash in base64 encoding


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

        if len(self.value) != HASHED_USERNAME_LENGTH:
            raise UsernameHashValidationError(
                reason=f"must be a valid hashed username of exactly"
                f" {HASHED_USERNAME_LENGTH} characters."
            )
