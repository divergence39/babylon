from datetime import UTC, datetime, timedelta

from babylon.auth.infrastructure.system_clock import SystemClock


class TestSystemClock:
    def test_the_current_time_is_timezone_aware_in_utc(self) -> None:
        now = SystemClock().now()

        assert now.utcoffset() == timedelta(0)

    def test_the_clock_reads_the_system_time(self) -> None:
        before = datetime.now(UTC)

        now = SystemClock().now()

        after = datetime.now(UTC)
        assert before <= now <= after
