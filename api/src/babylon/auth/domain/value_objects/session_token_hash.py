"""Session token hash value object: the stored proof of a session token."""

import secrets
from dataclasses import dataclass, field

from babylon.auth.domain.exceptions import SessionTokenHashValidationError
from babylon.auth.domain.value_objects.canonical_base64 import (
    BASE64_32_BYTES_LENGTH,
    CANONICAL_BASE64_32_BYTES_PATTERN,
)


@dataclass(frozen=True)
class SessionTokenHash:
    """Represents the SHA-256 digest stored for a session token (ADR-011).

    The digest is a one-way function of a 256-bit random token, so it cannot be
    replayed as a token. It identifies a session, and it is kept out of the
    representation of this object as a precaution: ADR-011 does not require it
    to stay secret.

    Attributes:
        value (str): The 32-byte SHA-256 digest as canonical standard Base64.
    """

    value: str = field(repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.value, str):
            raise SessionTokenHashValidationError(reason="must be a string.")

        if not CANONICAL_BASE64_32_BYTES_PATTERN.fullmatch(self.value):
            raise SessionTokenHashValidationError(
                reason=f"must be the canonical Base64 encoding of a SHA-256 "
                f"digest ({BASE64_32_BYTES_LENGTH} characters, one trailing '=')."
            )

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SessionTokenHash):
            return NotImplemented
        return secrets.compare_digest(self.value, other.value)
