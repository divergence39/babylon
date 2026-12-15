"""Port for the keyed blind index that identifies users in storage (ADR-009)."""

from abc import ABC, abstractmethod

from babylon.auth.domain.value_objects import UsernameHash, UsernameIndex


class IUsernameIndexer(ABC):
    """Derives the stored username index from the lookup value sent by the client."""

    @abstractmethod
    def compute_index(self, username_hash: UsernameHash) -> UsernameIndex:
        """Compute the blind index under which a user is stored and looked up.

        Args:
            username_hash: Lookup value sent by the client. It must never be
                stored or logged.

        Returns:
            An index that is always the same for the same lookup value and that
            cannot be computed without the server-side key.
        """
