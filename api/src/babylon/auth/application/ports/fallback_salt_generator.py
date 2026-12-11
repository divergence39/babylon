"""Port for the decoy salts returned for unknown users."""

from abc import ABC, abstractmethod

from babylon.auth.domain.value_objects import MasterPasswordSalt, UsernameHash


class IFallbackSaltGenerator(ABC):
    """Generates decoy salts so that unknown users cannot be enumerated."""

    @abstractmethod
    def generate_fallback_salt(self, username_hash: UsernameHash) -> MasterPasswordSalt:
        """Generate a deterministic decoy salt, indistinguishable from a real one.

        Args:
            username_hash: Hash of the username that has no registered account.

        Returns:
            A salt that is always the same for the same username hash.
        """
