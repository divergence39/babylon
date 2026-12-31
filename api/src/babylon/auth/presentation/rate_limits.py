"""Rate limits of the authentication endpoints, keyed by method and path."""

from collections.abc import Mapping
from typing import Final

from babylon.shared.infrastructure.rate_limiter import RateLimit

# The values come from ADR-014.
AUTH_RATE_LIMITS: Final[Mapping[tuple[str, str], RateLimit]] = {
    ("POST", "/users"): RateLimit(
        name="registration", capacity=10, seconds_per_token=360
    ),
    ("POST", "/auth/login-options"): RateLimit(
        name="login-options", capacity=30, seconds_per_token=2
    ),
    ("POST", "/auth/login"): RateLimit(name="login", capacity=10, seconds_per_token=60),
    # Apart from the login, so that failed logins cannot block a password change.
    ("PUT", "/users/me/credentials"): RateLimit(
        name="rotation", capacity=10, seconds_per_token=60
    ),
}
