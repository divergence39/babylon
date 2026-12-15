"""Server-side authentication hash value object encoded as Argon2id PHC."""

import hmac
import re
from dataclasses import dataclass
from typing import Final

from babylon.auth.domain.exceptions import ServerAuthHashValidationError

# Explicit ASCII classes: `\d` also matches non-ASCII decimal digits, which pass
# int() conversion but make hmac.compare_digest raise TypeError. No leading
# zeros, as the PHC format requires, so each cost has one spelling (zero itself
# is below every minimum). The digit count is bounded by
# MAX_SERVER_AUTH_HASH_LENGTH, checked before this pattern and int().
ARGON2ID_PATTERN: Final = re.compile(
    r"^\$argon2id\$v=19\$m=(?P<m>[1-9][0-9]*),t=(?P<t>[1-9][0-9]*),p=(?P<p>[1-9][0-9]*)"
    r"\$[A-Za-z0-9+/=_-]+\$[A-Za-z0-9+/=_-]+$"
)

# A PHC string with a 32-byte hash needs about 100 characters: the limit only
# stops unbounded input from being stored or compared.
MAX_SERVER_AUTH_HASH_LENGTH: Final[int] = 256

# DoS Protection Bounds
_MIN_MEMORY_COST: Final[int] = 16_384
_MAX_MEMORY_COST: Final[int] = 262_144
_MIN_TIME_COST: Final[int] = 1
_MAX_TIME_COST: Final[int] = 10
_MIN_PARALLELISM_COST: Final[int] = 1
_MAX_PARALLELISM_COST: Final[int] = 16


@dataclass(frozen=True)
class ServerAuthHash:
    """Represents an Argon2id PHC hash used for server-side authentication.

    Attributes:
        value (str): The complete Argon2id PHC hash string.
    """

    value: str

    def __post_init__(self) -> None:
        if not isinstance(self.value, str):
            raise ServerAuthHashValidationError(reason="must be a string.")

        if len(self.value) > MAX_SERVER_AUTH_HASH_LENGTH:
            raise ServerAuthHashValidationError(
                reason=f"must have at most {MAX_SERVER_AUTH_HASH_LENGTH} characters."
            )

        match = ARGON2ID_PATTERN.fullmatch(self.value)
        if not match:
            raise ServerAuthHashValidationError(
                reason="must be a valid Argon2id v19 PHC string."
            )

        memory_cost = int(match.group("m"))
        time_cost = int(match.group("t"))
        parallelism = int(match.group("p"))

        if not (_MIN_MEMORY_COST <= memory_cost <= _MAX_MEMORY_COST):
            raise ServerAuthHashValidationError(
                reason=f"memory cost must be between "
                f"{_MIN_MEMORY_COST} and {_MAX_MEMORY_COST}.",
            )

        if not (_MIN_TIME_COST <= time_cost <= _MAX_TIME_COST):
            raise ServerAuthHashValidationError(
                reason=f"time cost must be between "
                f"{_MIN_TIME_COST} and {_MAX_TIME_COST}.",
            )

        if not (_MIN_PARALLELISM_COST <= parallelism <= _MAX_PARALLELISM_COST):
            raise ServerAuthHashValidationError(
                reason=f"parallelism cost must be between "
                f"{_MIN_PARALLELISM_COST} and {_MAX_PARALLELISM_COST}.",
            )

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, ServerAuthHash):
            return NotImplemented
        return hmac.compare_digest(self.value, other.value)

    def __ne__(self, other: object) -> bool:
        return not self.__eq__(other)
