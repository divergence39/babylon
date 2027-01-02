from http import HTTPStatus

import pytest
from httpx import ASGITransport, AsyncClient

from babylon.main import app, create_app_behind_proxy
from babylon.shared.infrastructure.rate_limiter import RateLimiter
from tests.fake_clock import FakeMonotonicClock
from tests.settings_environment import set_settings_environment

# The settings environment trusts 10.20.30.0/24.
_PROXY_ADDRESS = "10.20.30.2"
# Just outside the trusted network, so that a wider one would be noticed.
_OUTSIDER_ADDRESS = "10.20.31.2"
_GENERAL_CAPACITY = 60


@pytest.fixture(autouse=True)
def isolated_application(monkeypatch: pytest.MonkeyPatch) -> None:
    set_settings_environment(monkeypatch)
    monkeypatch.setattr(
        app.state, "rate_limiter", RateLimiter(FakeMonotonicClock()), raising=False
    )


def _client_at(address: str) -> AsyncClient:
    return AsyncClient(
        base_url="http://testserver",
        transport=ASGITransport(
            app=create_app_behind_proxy(), client=(address, 50_000)
        ),
    )


async def test_clients_behind_the_proxy_have_separate_allowances() -> None:
    first = {"X-Forwarded-For": "192.0.2.1"}
    second = {"X-Forwarded-For": "198.51.100.1"}

    async with _client_at(_PROXY_ADDRESS) as proxy:
        for _ in range(_GENERAL_CAPACITY):
            await proxy.get("/unknown", headers=first)
        rejected = await proxy.get("/unknown", headers=first)
        served = await proxy.get("/unknown", headers=second)

    assert rejected.status_code == HTTPStatus.TOO_MANY_REQUESTS
    assert served.status_code == HTTPStatus.NOT_FOUND


async def test_a_forwarded_address_from_outside_the_proxy_network_is_ignored() -> None:
    async with _client_at(_OUTSIDER_ADDRESS) as client:
        for _ in range(_GENERAL_CAPACITY):
            await client.get("/unknown")
        response = await client.get(
            "/unknown", headers={"X-Forwarded-For": "192.0.2.1"}
        )

    assert response.status_code == HTTPStatus.TOO_MANY_REQUESTS
