"""Rate limiting with allowances kept in the memory of the process."""

from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass

_NANOSECONDS_PER_SECOND = 1_000_000_000
_MAX_REMEMBERED_BUCKETS = 10_000


@dataclass(frozen=True, slots=True)
class RateLimit:
    """Description of a limit on the requests of one client.

    Attributes:
        name: Identifier of the limit.
        capacity: Number of requests that can be made at once.
        seconds_per_token: Seconds needed to recover one request.
    """

    name: str
    capacity: int
    seconds_per_token: int


class RateLimiter:
    """Grants or rejects the requests of each client according to a limit."""

    def __init__(self, clock: Callable[[], int]) -> None:
        """Create a limiter that remembers no client.

        Args:
            clock: Returns the monotonic time in nanoseconds.
        """
        self._clock = clock
        # One instant is a whole bucket: the tokens missing from it follow from
        # the time left before it is full again.
        self._full_at: OrderedDict[tuple[str, str], int] = OrderedDict()

    def take_token(self, limit: RateLimit, client: str) -> int:
        """Count a request of a client against a limit.

        Args:
            limit: The limit that applies to the request.
            client: Identifier of the client making the request.

        Returns:
            0 if the request is allowed, otherwise the number of whole seconds
            the client must wait.
        """
        key = (limit.name, client)
        now = self._clock()
        # Integers only: rounding errors of floats could reject a client that
        # has waited exactly the announced time.
        period = limit.seconds_per_token * _NANOSECONDS_PER_SECOND
        full_at = max(self._full_at.get(key, now), now)
        wait = full_at - now - (limit.capacity - 1) * period
        if wait <= 0:
            full_at += period
        self._full_at[key] = full_at
        self._full_at.move_to_end(key)
        if len(self._full_at) > _MAX_REMEMBERED_BUCKETS:
            # A missing bucket counts as full, which the least recently used one
            # is the most likely to be.
            self._full_at.popitem(last=False)
        # Negated twice, so that the floor division rounds up.
        return max(0, -(-wait // _NANOSECONDS_PER_SECOND))
