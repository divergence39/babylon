"""Keyed blind index value object, the only username-derived value stored (ADR-009)."""

import re
from dataclasses import dataclass
from typing import Final

from babylon.auth.domain.exceptions import UsernameIndexValidationError

USERNAME_INDEX_LENGTH: Final[int] = 44  # Length of an HMAC-SHA256 digest in Base64

# Same canonical encoding as the username hash: 32 bytes, one trailing "=" and the
# unused bits of the last data character set to zero, so one user has one index.
USERNAME_INDEX_PATTERN: Final = re.compile(r"[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=")


@dataclass(frozen=True)
class UsernameIndex:
    """Keyed blind index identifying a user in storage.

    The server derives it from the lookup value sent by the client with a secret
    key, so a stored index cannot be matched against a dictionary of usernames.

    Attributes:
        value (str): The Base64-encoded index.
    """

    value: str

    def __post_init__(self) -> None:
        if not isinstance(self.value, str):
            raise UsernameIndexValidationError(reason="must be a string.")

        if not USERNAME_INDEX_PATTERN.fullmatch(self.value):
            raise UsernameIndexValidationError(
                reason=f"must be the canonical Base64 encoding of an HMAC-SHA256 "
                f"digest ({USERNAME_INDEX_LENGTH} characters, one trailing '=')."
            )
