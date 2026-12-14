"""HMAC-based decoy salt generator for unknown users."""

import base64
import hashlib
import hmac

from babylon.auth.application.ports import IFallbackSaltGenerator
from babylon.auth.domain.value_objects import MasterPasswordSalt, UsernameHash


class HmacFallbackSaltGenerator(IFallbackSaltGenerator):
    """Derives decoy salts with HMAC-SHA256 under a server-side secret key.

    The output has the same shape as a real salt (Base64 of 32 bytes), is stable
    for a given username hash, and cannot be computed or told apart from a real
    salt without the key.
    """

    def __init__(self, key: bytes) -> None:
        """Initialize the generator.

        Args:
            key: Secret HMAC key. Its strength is validated at the configuration
                boundary, not here.
        """
        self._key = key

    def generate_fallback_salt(self, username_hash: UsernameHash) -> MasterPasswordSalt:
        """Generate the decoy salt for a username hash.

        Args:
            username_hash: Hash of the username that has no registered account.

        Returns:
            A deterministic salt made of 32 pseudo-random bytes, Base64 encoded.
        """
        digest = hmac.new(
            self._key, username_hash.value.encode(), hashlib.sha256
        ).digest()
        return MasterPasswordSalt(base64.b64encode(digest).decode())
