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


class FakeMonotonicClock:
    """Returns a monotonic time in nanoseconds that tests move forward explicitly."""

    def __init__(self) -> None:
        # The origin of a monotonic clock is arbitrary: not zero, not a whole second.
        self._now = 123_456_789_012_345

    def __call__(self) -> int:
        return self._now

    def advance(self, *, seconds: int = 0, nanoseconds: int = 0) -> None:
        self._now += seconds * 1_000_000_000 + nanoseconds
