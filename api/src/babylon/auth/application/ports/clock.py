"""Port for reading the current time."""

from abc import ABC, abstractmethod
from datetime import datetime


class IClock(ABC):
    """Provides the current time, so that expiry logic can be tested."""

    @abstractmethod
    def now(self) -> datetime:
        """Return the current time.

        Returns:
            A timezone-aware datetime in UTC.
        """
