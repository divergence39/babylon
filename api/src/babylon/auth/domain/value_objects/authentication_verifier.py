"""Authentication verifier value object: the stored proof of an Authentication Key."""

import secrets
from dataclasses import dataclass, field

from babylon.auth.domain.exceptions import AuthenticationVerifierValidationError
from babylon.auth.domain.value_objects.canonical_base64 import (
    BASE64_32_BYTES_LENGTH,
    CANONICAL_BASE64_32_BYTES_PATTERN,
)


@dataclass(frozen=True)
class AuthenticationVerifier:
    """Represents the peppered verifier stored for a user's Authentication Key.

    The verifier is a one-way function of the key under a server secret
    (ADR-010): it cannot be replayed to log in. Together with that secret it
    would allow offline guessing, so it is kept out of the representation of
    this object as well.

    Attributes:
        value (str): The 32-byte HMAC-SHA256 digest as canonical standard Base64.
    """

    value: str = field(repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.value, str):
            raise AuthenticationVerifierValidationError(reason="must be a string.")

        if not CANONICAL_BASE64_32_BYTES_PATTERN.fullmatch(self.value):
            raise AuthenticationVerifierValidationError(
                reason=f"must be the canonical Base64 encoding of an HMAC-SHA256 "
                f"digest ({BASE64_32_BYTES_LENGTH} characters, one trailing '=')."
            )

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, AuthenticationVerifier):
            return NotImplemented
        return secrets.compare_digest(self.value, other.value)
