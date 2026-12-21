"""Port for generating session tokens and deriving the hash that is stored."""

from abc import ABC, abstractmethod

from babylon.auth.domain.value_objects import SessionToken, SessionTokenHash


class ISessionTokenService(ABC):
    """Generates session tokens and hashes them for storage (ADR-011)."""

    @abstractmethod
    def generate_token(self) -> SessionToken:
        """Generate a new session token.

        Returns:
            A token with 256 bits of entropy from a cryptographically secure
            source, so a repeated token is negligibly unlikely.
        """

    @abstractmethod
    def hash_token(self, token: SessionToken) -> SessionTokenHash:
        """Hash a session token for storage and lookup.

        Args:
            token: The token generated at login or presented by the client.

        Returns:
            A hash that is always the same for the same token and from which the
            token cannot be recovered.
        """
