"""Port for deriving the stored verifier of an Authentication Key."""

from abc import ABC, abstractmethod

from babylon.auth.domain.value_objects import AuthenticationKey, AuthenticationVerifier


class IAuthenticationVerifierDeriver(ABC):
    """Derives the verifier stored in place of an Authentication Key (ADR-010)."""

    @abstractmethod
    def derive_verifier(
        self, authentication_key: AuthenticationKey
    ) -> AuthenticationVerifier:
        """Derive the verifier of an Authentication Key.

        Args:
            authentication_key: The key sent by the client.

        Returns:
            A verifier that is always the same for the same key, cannot be
            replayed at login, and cannot be used to test guesses without the
            server secret.
        """
