"""Keyed blind index value object, the only username-derived value stored (ADR-009)."""

from dataclasses import dataclass, field

from babylon.auth.domain.exceptions import UsernameIndexValidationError
from babylon.auth.domain.value_objects.canonical_base64 import (
    BASE64_32_BYTES_LENGTH,
    CANONICAL_BASE64_32_BYTES_PATTERN,
)


@dataclass(frozen=True)
class UsernameIndex:
    """Keyed blind index identifying a user in storage.

    The server derives it from the lookup value sent by the client with a secret
    key, so a stored index cannot be matched against a dictionary of usernames.

    Attributes:
        value (str): The Base64-encoded index.
    """

    value: str = field(repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.value, str):
            raise UsernameIndexValidationError(reason="must be a string.")

        if not CANONICAL_BASE64_32_BYTES_PATTERN.fullmatch(self.value):
            raise UsernameIndexValidationError(
                reason=f"must be the canonical Base64 encoding of an HMAC-SHA256 "
                f"digest ({BASE64_32_BYTES_LENGTH} characters, one trailing '=')."
            )
