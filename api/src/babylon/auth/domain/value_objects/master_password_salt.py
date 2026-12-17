"""Master-password salt value object: the KDF salt chosen by the client."""

from dataclasses import dataclass

from babylon.auth.domain.exceptions import MasterPasswordSaltValidationError
from babylon.auth.domain.value_objects.canonical_base64 import (
    BASE64_32_BYTES_LENGTH,
    CANONICAL_BASE64_32_BYTES_PATTERN,
)


@dataclass(frozen=True)
class MasterPasswordSalt:
    """Represents the persisted salt associated with master-password derivation.

    Attributes:
        value (str): The 32-byte salt as canonical standard Base64.
    """

    value: str

    def __post_init__(self) -> None:
        if not isinstance(self.value, str):
            raise MasterPasswordSaltValidationError(reason="must be a string.")

        if not CANONICAL_BASE64_32_BYTES_PATTERN.fullmatch(self.value):
            raise MasterPasswordSaltValidationError(
                reason=f"must be the canonical Base64 encoding of 32 bytes "
                f"({BASE64_32_BYTES_LENGTH} characters, one trailing '=')."
            )
