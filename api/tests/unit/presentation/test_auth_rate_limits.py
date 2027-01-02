from babylon.auth.presentation.rate_limits import AUTH_RATE_LIMITS
from babylon.main import app


def test_every_auth_rate_limit_belongs_to_an_existing_endpoint() -> None:
    """A renamed path would otherwise move silently to the general limit."""
    endpoints = {
        (method.upper(), path)
        for path, operations in app.openapi()["paths"].items()
        for method in operations
    }

    assert AUTH_RATE_LIMITS
    assert set(AUTH_RATE_LIMITS) - endpoints == set()
