"""Clock adapter backed by the system time."""

from datetime import UTC, datetime

from babylon.auth.application.ports import IClock


class SystemClock(IClock):
    """Reads the current time from the operating system."""

    def now(self) -> datetime:
        """Return the current time.

        Returns:
            A timezone-aware datetime in UTC.
        """
        return datetime.now(UTC)
