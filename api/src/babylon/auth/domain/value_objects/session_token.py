"""Session token value object: the bearer credential of an authenticated session."""

import secrets
from dataclasses import dataclass, field

from babylon.auth.domain.exceptions import SessionTokenValidationError
from babylon.auth.domain.value_objects.canonical_base64 import (
    BASE64_32_BYTES_LENGTH,
    CANONICAL_BASE64_32_BYTES_PATTERN,
)


@dataclass(frozen=True)
class SessionToken:
    """Represents the plaintext session token the client presents (ADR-011).

    The token is a bearer credential: whoever holds it acts as the user until the
    session ends. It is never stored (only its hash is, see SessionTokenHash), and
    it is kept out of the representation of this object and of every validation
    error.

    Attributes:
        value (str): The 32-byte token as canonical standard Base64.
    """

    value: str = field(repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.value, str):
            raise SessionTokenValidationError(reason="must be a string.")

        if not CANONICAL_BASE64_32_BYTES_PATTERN.fullmatch(self.value):
            raise SessionTokenValidationError(
                reason=f"must be the canonical Base64 encoding of 32 bytes "
                f"({BASE64_32_BYTES_LENGTH} characters, one trailing '=')."
            )

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SessionToken):
            return NotImplemented
        return secrets.compare_digest(self.value, other.value)
