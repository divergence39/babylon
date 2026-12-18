"""User repository port definitions."""

from abc import ABC, abstractmethod

from babylon.auth.domain.entities import User
from babylon.auth.domain.value_objects import UserId, UsernameIndex


class IUserRepository(ABC):
    """Mapping between the domain User aggregate root and persistent storage."""

    @abstractmethod
    async def add(self, user: User) -> None:
        """Add a new user entity to the repository.

        Args:
            user (User): The user entity to add.

        Raises:
            UserAlreadyExistsError: If the username is already taken.
        """
        pass

    @abstractmethod
    async def update(self, user: User) -> None:
        """Update an existing user entity in the repository.

        Args:
            user (User): The user entity to update.

        Raises:
            UserAlreadyExistsError: If the new username is already taken.
            UserConcurrencyError: If the stored user no longer has the version
                the entity was loaded with.
        """
        pass

    @abstractmethod
    async def find_by_id(self, id: UserId) -> User | None:
        """Find a single user by their unique identity.

        Args:
            id (UserId): The unique identifier.

        Returns:
            User | None: The user entity if found, None otherwise.
        """
        pass

    @abstractmethod
    async def find_by_username_index(
        self, username_index: UsernameIndex
    ) -> User | None:
        """Find a single user by the keyed blind index of their username.

        Args:
            username_index (UsernameIndex): The username index to search by.

        Returns:
            User | None: The user entity if found, None otherwise.
        """
        pass

    @abstractmethod
    async def find_by_username_index_for_login(
        self, username_index: UsernameIndex
    ) -> User | None:
        """Find a user by username index, to open a session for them.

        Unlike find_by_username_index, the user row stays share-locked until
        the unit of work ends. A concurrent credential rotation of that user
        therefore either waits for the login to commit, and its revocation then
        sees the new session, or commits first, and the login reads the rotated
        verifier and fails. Without the lock a login could outlive a rotation
        that it started before.

        Args:
            username_index (UsernameIndex): The username index to search by.

        Returns:
            User | None: The user entity if found, None otherwise.
        """
        pass
