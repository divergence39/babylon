"""Test clock, shared by the unit and the integration tests."""

from datetime import UTC, datetime, timedelta

from babylon.auth.application.ports import IClock


class FakeClock(IClock):
    """Returns a fixed instant that tests move forward explicitly."""

    def __init__(self, now: datetime = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)) -> None:
        self._now = now

    def now(self) -> datetime:
        return self._now

    def advance(self, delta: timedelta) -> None:
        self._now += delta
