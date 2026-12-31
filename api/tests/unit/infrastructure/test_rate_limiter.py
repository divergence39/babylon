import pytest

from babylon.shared.infrastructure.rate_limiter import RateLimit, RateLimiter
from tests.fake_clock import FakeMonotonicClock

LIMIT = RateLimit(name="login", capacity=3, seconds_per_token=10)
# Same numbers as LIMIT, so that only the identity of the limit tells them apart.
OTHER_LIMIT = RateLimit(name="rotation", capacity=3, seconds_per_token=10)
# A slow refill: nothing comes back while the memory is filled.
SINGLE = RateLimit(name="single", capacity=1, seconds_per_token=3600)
DOUBLE = RateLimit(name="double", capacity=2, seconds_per_token=3600)
CLIENT = "192.0.2.1"
OTHER_CLIENT = "192.0.2.2"
MAX_REMEMBERED_PAIRS = 10_000


class TestAllowance:
    @pytest.mark.parametrize("capacity", [1, 3, 60])
    def test_an_unseen_client_can_make_as_many_requests_as_the_capacity_at_once(
        self, capacity: int
    ) -> None:
        limiter = RateLimiter(FakeMonotonicClock())
        limit = RateLimit(name="any", capacity=capacity, seconds_per_token=10)

        waits = [limiter.take_token(limit, CLIENT) for _ in range(capacity)]

        assert waits == [0] * capacity

    @pytest.mark.parametrize("capacity", [1, 3, 60])
    def test_the_request_beyond_the_capacity_is_rejected(self, capacity: int) -> None:
        limiter = RateLimiter(FakeMonotonicClock())
        limit = RateLimit(name="any", capacity=capacity, seconds_per_token=10)
        for _ in range(capacity):
            limiter.take_token(limit, CLIENT)

        wait = limiter.take_token(limit, CLIENT)

        assert wait == 10


class TestRecovery:
    def test_one_request_comes_back_after_one_interval(self) -> None:
        clock = FakeMonotonicClock()
        limiter = RateLimiter(clock)
        for _ in range(LIMIT.capacity):
            limiter.take_token(LIMIT, CLIENT)

        clock.advance(seconds=10)

        assert limiter.take_token(LIMIT, CLIENT) == 0
        assert limiter.take_token(LIMIT, CLIENT) == 10

    def test_no_request_comes_back_before_the_interval_has_passed(self) -> None:
        clock = FakeMonotonicClock()
        limiter = RateLimiter(clock)
        for _ in range(LIMIT.capacity):
            limiter.take_token(LIMIT, CLIENT)

        clock.advance(seconds=10, nanoseconds=-1)

        assert limiter.take_token(LIMIT, CLIENT) > 0

    def test_two_intervals_give_back_two_requests_and_not_the_whole_capacity(
        self,
    ) -> None:
        clock = FakeMonotonicClock()
        limiter = RateLimiter(clock)
        for _ in range(LIMIT.capacity):
            limiter.take_token(LIMIT, CLIENT)

        clock.advance(seconds=20)

        assert limiter.take_token(LIMIT, CLIENT) == 0
        assert limiter.take_token(LIMIT, CLIENT) == 0
        assert limiter.take_token(LIMIT, CLIENT) == 10

    def test_time_beyond_an_interval_counts_towards_the_next_request(self) -> None:
        clock = FakeMonotonicClock()
        limiter = RateLimiter(clock)
        for _ in range(LIMIT.capacity):
            limiter.take_token(LIMIT, CLIENT)
        clock.advance(seconds=15)
        limiter.take_token(LIMIT, CLIENT)

        clock.advance(seconds=5)

        assert limiter.take_token(LIMIT, CLIENT) == 0

    def test_a_long_idle_time_never_gives_more_than_the_capacity(self) -> None:
        clock = FakeMonotonicClock()
        limiter = RateLimiter(clock)
        for _ in range(LIMIT.capacity):
            limiter.take_token(LIMIT, CLIENT)

        clock.advance(seconds=1_000_000)

        for _ in range(LIMIT.capacity):
            assert limiter.take_token(LIMIT, CLIENT) == 0
        assert limiter.take_token(LIMIT, CLIENT) == 10

    def test_time_spent_with_a_full_allowance_is_not_saved_for_later(self) -> None:
        clock = FakeMonotonicClock()
        limiter = RateLimiter(clock)
        limiter.take_token(LIMIT, CLIENT)
        clock.advance(seconds=25)
        for _ in range(LIMIT.capacity):
            limiter.take_token(LIMIT, CLIENT)

        clock.advance(seconds=5)

        assert limiter.take_token(LIMIT, CLIENT) == 5


class TestAnnouncedWait:
    @pytest.mark.parametrize(
        ("elapsed_nanoseconds", "expected_wait"),
        [
            (0, 10),
            (1, 10),
            (3_999_999_999, 7),
            (4_000_000_000, 6),
            (4_000_000_001, 6),
            (9_000_000_000, 1),
            (9_999_999_999, 1),
        ],
    )
    def test_the_wait_is_the_time_to_the_next_request_rounded_up_to_seconds(
        self, elapsed_nanoseconds: int, expected_wait: int
    ) -> None:
        clock = FakeMonotonicClock()
        limiter = RateLimiter(clock)
        for _ in range(LIMIT.capacity):
            limiter.take_token(LIMIT, CLIENT)
        clock.advance(nanoseconds=elapsed_nanoseconds)

        wait = limiter.take_token(LIMIT, CLIENT)

        assert wait == expected_wait

    @pytest.mark.parametrize("seconds_per_token", [1, 7, 360])
    @pytest.mark.parametrize("elapsed_nanoseconds", [0, 1, 333_333_333, 999_999_999])
    def test_a_client_that_waits_exactly_the_announced_time_is_allowed(
        self, seconds_per_token: int, elapsed_nanoseconds: int
    ) -> None:
        clock = FakeMonotonicClock()
        limiter = RateLimiter(clock)
        limit = RateLimit(name="any", capacity=3, seconds_per_token=seconds_per_token)
        for _ in range(limit.capacity):
            limiter.take_token(limit, CLIENT)
        clock.advance(nanoseconds=elapsed_nanoseconds)
        wait = limiter.take_token(limit, CLIENT)

        clock.advance(seconds=wait)

        assert limiter.take_token(limit, CLIENT) == 0

    def test_the_announced_wait_stays_true_over_many_recoveries(self) -> None:
        clock = FakeMonotonicClock()
        limiter = RateLimiter(clock)
        for _ in range(LIMIT.capacity):
            limiter.take_token(LIMIT, CLIENT)

        for _ in range(1_000):
            clock.advance(nanoseconds=333_333_333)
            wait = limiter.take_token(LIMIT, CLIENT)
            assert wait > 0
            clock.advance(seconds=wait)
            assert limiter.take_token(LIMIT, CLIENT) == 0


class TestRejectedRequests:
    def test_insisting_does_not_postpone_the_recovery(self) -> None:
        clock = FakeMonotonicClock()
        limiter = RateLimiter(clock)
        for _ in range(LIMIT.capacity):
            limiter.take_token(LIMIT, CLIENT)

        waits = []
        for _ in range(10):
            waits.append(limiter.take_token(LIMIT, CLIENT))
            clock.advance(seconds=1)

        assert waits == [10, 9, 8, 7, 6, 5, 4, 3, 2, 1]
        assert limiter.take_token(LIMIT, CLIENT) == 0

    def test_a_burst_of_rejected_requests_costs_nothing(self) -> None:
        clock = FakeMonotonicClock()
        limiter = RateLimiter(clock)
        for _ in range(LIMIT.capacity):
            limiter.take_token(LIMIT, CLIENT)
        for _ in range(100):
            limiter.take_token(LIMIT, CLIENT)

        clock.advance(seconds=10)

        assert limiter.take_token(LIMIT, CLIENT) == 0


class TestSeparateAllowances:
    def test_each_client_has_its_own_allowance(self) -> None:
        limiter = RateLimiter(FakeMonotonicClock())
        for _ in range(LIMIT.capacity):
            limiter.take_token(LIMIT, CLIENT)

        for _ in range(LIMIT.capacity):
            assert limiter.take_token(LIMIT, OTHER_CLIENT) == 0
        assert limiter.take_token(LIMIT, CLIENT) > 0

    def test_each_limit_of_a_client_has_its_own_allowance(self) -> None:
        limiter = RateLimiter(FakeMonotonicClock())
        for _ in range(LIMIT.capacity):
            limiter.take_token(LIMIT, CLIENT)

        for _ in range(OTHER_LIMIT.capacity):
            assert limiter.take_token(OTHER_LIMIT, CLIENT) == 0
        assert limiter.take_token(LIMIT, CLIENT) > 0

    def test_requests_of_another_client_do_not_delay_the_recovery(self) -> None:
        clock = FakeMonotonicClock()
        limiter = RateLimiter(clock)
        for _ in range(LIMIT.capacity):
            limiter.take_token(LIMIT, CLIENT)
        clock.advance(seconds=5)
        limiter.take_token(LIMIT, OTHER_CLIENT)

        clock.advance(seconds=5)

        assert limiter.take_token(LIMIT, CLIENT) == 0

    def test_requests_against_another_limit_do_not_delay_the_recovery(self) -> None:
        clock = FakeMonotonicClock()
        limiter = RateLimiter(clock)
        for _ in range(LIMIT.capacity):
            limiter.take_token(LIMIT, CLIENT)
        clock.advance(seconds=5)
        limiter.take_token(OTHER_LIMIT, CLIENT)

        clock.advance(seconds=5)

        assert limiter.take_token(LIMIT, CLIENT) == 0


class TestBoundedMemory:
    def test_ten_thousand_pairs_are_remembered(self) -> None:
        clock = FakeMonotonicClock()
        limiter = RateLimiter(clock)
        limiter.take_token(SINGLE, CLIENT)
        for number in range(MAX_REMEMBERED_PAIRS - 1):
            clock.advance(nanoseconds=1)
            limiter.take_token(SINGLE, f"client-{number}")

        assert limiter.take_token(SINGLE, CLIENT) > 0

    def test_one_pair_too_many_makes_the_oldest_one_start_as_new(self) -> None:
        clock = FakeMonotonicClock()
        limiter = RateLimiter(clock)
        limiter.take_token(DOUBLE, CLIENT)
        limiter.take_token(DOUBLE, CLIENT)
        for number in range(MAX_REMEMBERED_PAIRS):
            clock.advance(nanoseconds=1)
            limiter.take_token(SINGLE, f"client-{number}")

        assert limiter.take_token(DOUBLE, CLIENT) == 0
        assert limiter.take_token(DOUBLE, CLIENT) == 0
        assert limiter.take_token(DOUBLE, CLIENT) > 0

    def test_one_pair_too_many_forgets_only_the_oldest_one(self) -> None:
        clock = FakeMonotonicClock()
        limiter = RateLimiter(clock)
        limiter.take_token(SINGLE, CLIENT)
        clock.advance(nanoseconds=1)
        limiter.take_token(SINGLE, OTHER_CLIENT)
        for number in range(MAX_REMEMBERED_PAIRS - 1):
            clock.advance(nanoseconds=1)
            limiter.take_token(SINGLE, f"client-{number}")

        assert limiter.take_token(SINGLE, OTHER_CLIENT) > 0

    def test_a_remembered_pair_making_a_request_forgets_no_other_pair(self) -> None:
        clock = FakeMonotonicClock()
        limiter = RateLimiter(clock)
        limiter.take_token(SINGLE, CLIENT)
        clock.advance(nanoseconds=1)
        limiter.take_token(SINGLE, OTHER_CLIENT)
        for number in range(MAX_REMEMBERED_PAIRS - 2):
            clock.advance(nanoseconds=1)
            limiter.take_token(SINGLE, f"client-{number}")

        clock.advance(nanoseconds=1)
        limiter.take_token(SINGLE, OTHER_CLIENT)

        assert limiter.take_token(SINGLE, CLIENT) > 0

    def test_a_recent_allowed_request_keeps_a_pair_in_memory(self) -> None:
        clock = FakeMonotonicClock()
        limiter = RateLimiter(clock)
        limiter.take_token(DOUBLE, CLIENT)
        clock.advance(nanoseconds=1)
        limiter.take_token(DOUBLE, OTHER_CLIENT)
        clock.advance(nanoseconds=1)
        limiter.take_token(DOUBLE, CLIENT)
        for number in range(MAX_REMEMBERED_PAIRS - 1):
            clock.advance(nanoseconds=1)
            limiter.take_token(SINGLE, f"client-{number}")

        assert limiter.take_token(DOUBLE, CLIENT) > 0
        assert limiter.take_token(DOUBLE, OTHER_CLIENT) == 0
        assert limiter.take_token(DOUBLE, OTHER_CLIENT) == 0

    def test_a_recent_rejected_request_keeps_a_pair_in_memory(self) -> None:
        clock = FakeMonotonicClock()
        limiter = RateLimiter(clock)
        limiter.take_token(SINGLE, CLIENT)
        clock.advance(nanoseconds=1)
        limiter.take_token(SINGLE, OTHER_CLIENT)
        clock.advance(nanoseconds=1)
        limiter.take_token(SINGLE, CLIENT)
        for number in range(MAX_REMEMBERED_PAIRS - 1):
            clock.advance(nanoseconds=1)
            limiter.take_token(SINGLE, f"client-{number}")

        assert limiter.take_token(SINGLE, CLIENT) > 0
        assert limiter.take_token(SINGLE, OTHER_CLIENT) == 0

    def test_the_bound_covers_the_pairs_of_all_limits_together(self) -> None:
        clock = FakeMonotonicClock()
        limiter = RateLimiter(clock)
        limiter.take_token(SINGLE, CLIENT)
        for number in range(MAX_REMEMBERED_PAIRS // 2):
            clock.advance(nanoseconds=1)
            limiter.take_token(LIMIT, f"client-{number}")
            limiter.take_token(OTHER_LIMIT, f"client-{number}")

        assert limiter.take_token(SINGLE, CLIENT) == 0

    def test_forgetting_one_limit_of_a_client_keeps_its_other_limits(self) -> None:
        clock = FakeMonotonicClock()
        limiter = RateLimiter(clock)
        limiter.take_token(DOUBLE, CLIENT)
        limiter.take_token(DOUBLE, CLIENT)
        clock.advance(nanoseconds=1)
        limiter.take_token(SINGLE, CLIENT)
        for number in range(MAX_REMEMBERED_PAIRS - 1):
            clock.advance(nanoseconds=1)
            limiter.take_token(SINGLE, f"client-{number}")

        assert limiter.take_token(SINGLE, CLIENT) > 0
        assert limiter.take_token(DOUBLE, CLIENT) == 0
