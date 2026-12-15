"""Master-password salt value object with minimum entropy-related constraints."""

import re
from dataclasses import dataclass
from typing import Final

from babylon.auth.domain.exceptions import MasterPasswordSaltValidationError

MIN_SALT_LENGTH: Final[int] = 32
# Generous upper bound (a 32-byte salt is 44 characters): it only stops unbounded
# input; the exact salt length is left to the cryptographic specification (#36).
MAX_SALT_LENGTH: Final[int] = 128
BASE64_PATTERN: Final = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")


@dataclass(frozen=True)
class MasterPasswordSalt:
    """Represents the persisted salt associated with master-password derivation.

    Attributes:
        value (str): The salt string value.
    """

    value: str

    def __post_init__(self) -> None:
        if not isinstance(self.value, str):
            raise MasterPasswordSaltValidationError(reason="must be a string.")

        if len(self.value) < MIN_SALT_LENGTH:
            raise MasterPasswordSaltValidationError(
                reason=f"must have at least {MIN_SALT_LENGTH} characters.",
            )

        if len(self.value) > MAX_SALT_LENGTH:
            raise MasterPasswordSaltValidationError(
                reason=f"must have at most {MAX_SALT_LENGTH} characters.",
            )

        if not BASE64_PATTERN.fullmatch(self.value) or len(self.value) % 4 != 0:
            raise MasterPasswordSaltValidationError(
                reason="must be a valid Base64 encoded string with proper padding.",
            )
