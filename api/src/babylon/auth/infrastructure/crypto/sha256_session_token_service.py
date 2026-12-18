"""SHA-256 based generation and hashing of session tokens."""

import base64
import hashlib
import secrets
from typing import Final

from babylon.auth.application.ports import ISessionTokenService
from babylon.auth.domain.value_objects import SessionToken, SessionTokenHash

_TOKEN_SIZE_BYTES: Final = 32
# Domain separation label of the cryptographic specification §5.3. Changing it
# invalidates every stored session.
_HASH_LABEL: Final = b"babylon/session-token/v1"
_HASH_LABEL_SEPARATOR: Final = b"\x00"


class Sha256SessionTokenService(ISessionTokenService):
    """Generates random tokens and hashes them with a labelled SHA-256 (ADR-011).

    The token has 256 bits of entropy, so its hash needs no pepper and no slow
    key derivation: a database dump yields hashes from which no token can be
    recovered or guessed (cryptographic specification §5.3).
    """

    def generate_token(self) -> SessionToken:
        """Generate a new session token.

        Returns:
            32 bytes from the operating system's secure random source, as
            canonical standard Base64.
        """
        # Best effort only: the Base64 str handed to the caller holds the token
        # and token_bytes returns an immutable bytes copy, neither of which can
        # be wiped. The bytearray only limits the lifetime of the copy this
        # method controls.
        token_bytes = bytearray(secrets.token_bytes(_TOKEN_SIZE_BYTES))
        try:
            return SessionToken(base64.b64encode(token_bytes).decode())
        finally:
            token_bytes[:] = bytes(len(token_bytes))

    def hash_token(self, token: SessionToken) -> SessionTokenHash:
        """Hash a session token for storage and lookup.

        Args:
            token: The token generated at login or presented by the client.

        Returns:
            SHA-256 of the label, a zero byte and the 32 decoded token bytes,
            as canonical standard Base64.
        """
        # Best effort only: the Base64 str already holds the token and
        # b64decode returns an immutable bytes copy, neither of which can be
        # wiped. The bytearray only limits the lifetime of the copy this method
        # controls.
        token_bytes = bytearray(base64.b64decode(token.value, validate=True))
        try:
            # Fed in pieces so that no concatenated copy of the token is built.
            digest = hashlib.sha256()
            digest.update(_HASH_LABEL)
            digest.update(_HASH_LABEL_SEPARATOR)
            digest.update(token_bytes)
            token_hash = digest.digest()
        finally:
            token_bytes[:] = bytes(len(token_bytes))
        return SessionTokenHash(base64.b64encode(token_hash).decode())
