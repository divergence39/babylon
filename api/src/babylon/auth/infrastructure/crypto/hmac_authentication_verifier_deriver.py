"""HMAC-based derivation of the stored authentication verifiers."""

import base64
import hashlib
import hmac

from babylon.auth.application.ports import IAuthenticationVerifierDeriver
from babylon.auth.domain.value_objects import AuthenticationKey, AuthenticationVerifier


class HmacAuthenticationVerifierDeriver(IAuthenticationVerifierDeriver):
    """Derives verifiers with HMAC-SHA256 under a server-side pepper (ADR-010).

    A stored verifier cannot be replayed at login, and without the pepper it
    cannot be used to test master password guesses offline.
    """

    def __init__(self, pepper: bytes) -> None:
        """Initialize the deriver.

        Args:
            pepper: Secret HMAC key. Its strength is validated at the
                configuration boundary, not here.
        """
        self._pepper = pepper

    def derive_verifier(
        self, authentication_key: AuthenticationKey
    ) -> AuthenticationVerifier:
        """Derive the verifier of an Authentication Key.

        Args:
            authentication_key: The key sent by the client.

        Returns:
            The HMAC-SHA256 of the 32 decoded key bytes, Base64 encoded.
        """
        # The decoded key is a raw secret: keep it in a buffer we can wipe.
        # The str it comes from is immutable and outlives this call.
        key_bytes = bytearray(base64.b64decode(authentication_key.value, validate=True))
        try:
            digest = hmac.new(self._pepper, key_bytes, hashlib.sha256).digest()
        finally:
            key_bytes[:] = bytes(len(key_bytes))
        return AuthenticationVerifier(base64.b64encode(digest).decode())
