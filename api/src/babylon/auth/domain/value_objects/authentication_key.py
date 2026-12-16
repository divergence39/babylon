"""Authentication Key value object: the credential the client sends to log in."""

import secrets
from dataclasses import dataclass, field

from babylon.auth.domain.exceptions import AuthenticationKeyValidationError
from babylon.auth.domain.value_objects.canonical_base64 import (
    BASE64_32_BYTES_LENGTH,
    CANONICAL_BASE64_32_BYTES_PATTERN,
)


@dataclass(frozen=True)
class AuthenticationKey:
    """Represents the Authentication Key derived on the client (ADR-006).

    The key is a live credential: it is never stored (only a verifier derived
    from it is, see ADR-010), and it is kept out of the representation of this
    object and of every validation error.

    Attributes:
        value (str): The 32-byte key as canonical standard Base64.
    """

    value: str = field(repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.value, str):
            raise AuthenticationKeyValidationError(reason="must be a string.")

        if not CANONICAL_BASE64_32_BYTES_PATTERN.fullmatch(self.value):
            raise AuthenticationKeyValidationError(
                reason=f"must be the canonical Base64 encoding of 32 bytes "
                f"({BASE64_32_BYTES_LENGTH} characters, one trailing '=')."
            )

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, AuthenticationKey):
            return NotImplemented
        return secrets.compare_digest(self.value, other.value)
