"""Unit of Work port definition."""

import types
from abc import ABC, abstractmethod
from typing import Self

from babylon.auth.domain.ports.session_repository import ISessionRepository
from babylon.auth.domain.ports.user_repository import IUserRepository


class IUnitOfWork(ABC):
    """Abstract port defining the Unit of Work for transactional boundaries."""

    @property
    @abstractmethod
    def users(self) -> IUserRepository:
        """Access the user repository within the Unit of Work context."""
        raise NotImplementedError

    @property
    @abstractmethod
    def sessions(self) -> ISessionRepository:
        """Access the session repository within the Unit of Work context."""
        raise NotImplementedError

    @abstractmethod
    async def __aenter__(self) -> Self:
        """Enter the Unit of Work context."""
        raise NotImplementedError

    @abstractmethod
    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: types.TracebackType | None,
    ) -> None:
        """Exit the context, rolling back whatever was not committed.

        Leaving the context never commits: only ``commit()`` does.
        """
        raise NotImplementedError

    @abstractmethod
    async def commit(self) -> None:
        """Commits the active transaction."""
        raise NotImplementedError

    @abstractmethod
    async def rollback(self) -> None:
        """Rolls back the active transaction."""
        raise NotImplementedError
