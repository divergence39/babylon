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
    async def find_by_id_for_update(self, id: UserId) -> User | None:
        """Find a single user by their unique identity, reserving them.

        The user is reserved to the current unit of work until it ends, by commit
        or by rollback. Meanwhile no other unit of work can change the user, or
        read them through a ``_for_update`` method: it waits until this one ends,
        then sees the user as this one left it. Reads through the other ``find_*``
        methods do not wait. A user that does not exist reserves nothing.

        Use it when the decision to write depends on what was read, so that
        concurrent units of work take that decision one after the other. Reserve
        the user before any other write that concerns them (their sessions, or
        any row that references them), so that every unit of work takes its locks
        in the same order.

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
    async def find_by_username_index_for_update(
        self, username_index: UsernameIndex
    ) -> User | None:
        """Find a user by the keyed blind index of their username, reserving them.

        The user is reserved to the current unit of work until it ends, by commit
        or by rollback. Meanwhile no other unit of work can change the user, or
        read them through a ``_for_update`` method: it waits until this one ends,
        then sees the user as this one left it. Reads through the other ``find_*``
        methods do not wait. A user that does not exist reserves nothing.

        Use it when the decision to write depends on what was read, so that
        concurrent units of work take that decision one after the other. Reserve
        the user before any other write that concerns them (their sessions, or
        any row that references them), so that every unit of work takes its locks
        in the same order.

        Args:
            username_index (UsernameIndex): The username index to search by.

        Returns:
            User | None: The user entity if found, None otherwise.
        """
        pass
