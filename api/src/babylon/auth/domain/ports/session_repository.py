"""Session repository port definitions."""

from abc import ABC, abstractmethod

from babylon.auth.domain.entities import Session
from babylon.auth.domain.value_objects import SessionTokenHash, UserId


class ISessionRepository(ABC):
    """Mapping between the domain Session entity and persistent storage."""

    @abstractmethod
    async def add(self, session: Session) -> None:
        """Add a new session to the repository.

        Args:
            session (Session): The session to add.
        """
        pass

    @abstractmethod
    async def find_by_token_hash(self, token_hash: SessionTokenHash) -> Session | None:
        """Find a single session by the hash of its token.

        Expired sessions are returned as stored: deciding whether a session may
        still authenticate requests is up to the caller.

        Args:
            token_hash (SessionTokenHash): The hash of the session token.

        Returns:
            Session | None: The session if found, None otherwise.
        """
        pass

    @abstractmethod
    async def find_all_of_user(self, user_id: UserId) -> list[Session]:
        """Find every session of a user.

        Expired sessions are returned as stored, like in `find_by_token_hash`.

        Args:
            user_id (UserId): The user whose sessions are loaded.

        Returns:
            list[Session]: The sessions of the user, empty if there are none.
        """
        pass

    @abstractmethod
    async def record_use(self, session: Session) -> None:
        """Persist the last use time of a session.

        The stored time never moves backwards: concurrent writes keep the latest
        time, whatever their order. A session that no longer exists, for
        instance because it was revoked concurrently, is ignored.

        Args:
            session (Session): The session carrying the last use time to store.
        """
        pass

    @abstractmethod
    async def delete(self, token_hash: SessionTokenHash) -> None:
        """Delete a single session. Deleting an unknown session is not an error.

        Args:
            token_hash (SessionTokenHash): The hash of the session token.
        """
        pass

    @abstractmethod
    async def delete_if_unchanged(self, session: Session) -> None:
        """Delete a session only if it is still stored as it was given.

        A session whose use was recorded since it was loaded (a later last use
        time) is kept, and so is nothing at all if it no longer exists. This lets
        a caller act on a decision taken on what it read, such as that the
        session is expired, without losing a use recorded concurrently. The
        decision stays with the caller: the repository only checks that the
        session did not change.

        Args:
            session (Session): The session as it was loaded.
        """
        pass

    @abstractmethod
    async def delete_all_of_user(self, user_id: UserId) -> None:
        """Delete every session of a user, for instance at credential rotation.

        Args:
            user_id (UserId): The user whose sessions are revoked.
        """
        pass
