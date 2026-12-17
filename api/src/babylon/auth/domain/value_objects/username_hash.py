"""Lookup value sent by the client: a hash of the username, never stored (ADR-009)."""

from dataclasses import dataclass, field

from babylon.auth.domain.exceptions import UsernameHashValidationError
from babylon.auth.domain.value_objects.canonical_base64 import (
    BASE64_32_BYTES_LENGTH,
    CANONICAL_BASE64_32_BYTES_PATTERN,
)


@dataclass(frozen=True)
class UsernameHash:
    """Represents the lookup value the client derives from the username.

    The server only derives the stored UsernameIndex from it: the lookup value
    itself must never be stored or logged.

    Attributes:
        value (str): The hashed username value.
    """

    value: str = field(repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.value, str):
            raise UsernameHashValidationError(reason="must be a string.")

        # Canonical encoding matters here beyond input hygiene: the index is
        # computed on the decoded bytes, but the decoy salt of an unknown user is
        # computed on the Base64 text. Several encodings of the same bytes would
        # give an unknown user several decoy salts, while a real user always has
        # one, and that difference would reveal which usernames exist.
        if not CANONICAL_BASE64_32_BYTES_PATTERN.fullmatch(self.value):
            raise UsernameHashValidationError(
                reason=f"must be the canonical Base64 encoding of a SHA-256 digest "
                f"({BASE64_32_BYTES_LENGTH} characters, one trailing '=')."
            )
