from http import HTTPStatus
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from tests.fake_clock import FakeMonotonicClock
from tests.integration.factories import (
    DEFAULT_AUTHENTICATION_KEY,
    EXISTING_USER_LOOKUP_VALUE,
)

from .api_requests import (
    UNKNOWN_USERNAME_HASH,
    valid_register_payload,
)
from .conftest import CreateRegisteredUser, api_client

_REGISTRATION_CAPACITY = 10
_REGISTRATION_PERIOD_SECONDS = 360
_LOGIN_OPTIONS_CAPACITY = 30
_LOGIN_CAPACITY = 10


# Method, path, payload, capacity and recovery time of every limit.
_LIMITS: list[tuple[str, str, dict[str, Any] | None, int, int]] = [
    ("POST", "/users", {}, _REGISTRATION_CAPACITY, _REGISTRATION_PERIOD_SECONDS),
    ("POST", "/auth/login-options", {}, _LOGIN_OPTIONS_CAPACITY, 2),
    ("POST", "/auth/login", {}, _LOGIN_CAPACITY, 60),
    ("PUT", "/users/me/credentials", {}, 10, 60),
    ("DELETE", "/auth/session", None, 60, 1),
]


@pytest.mark.parametrize(
    ("method", "path", "payload", "capacity", "period_seconds"),
    _LIMITS,
    ids=["registration", "login-options", "login", "rotation", "any-other-request"],
)
async def test_each_endpoint_has_its_own_capacity_and_recovery_time(
    client: AsyncClient,
    rate_limit_clock: FakeMonotonicClock,
    method: str,
    path: str,
    payload: dict[str, Any] | None,
    capacity: int,
    period_seconds: int,
) -> None:
    for _ in range(capacity):
        response = await client.request(method, path, json=payload)
        assert response.status_code != HTTPStatus.TOO_MANY_REQUESTS

    rejected = await client.request(method, path, json=payload)
    rate_limit_clock.advance(seconds=period_seconds)
    recovered = await client.request(method, path, json=payload)

    assert rejected.status_code == HTTPStatus.TOO_MANY_REQUESTS
    assert rejected.headers["Retry-After"] == str(period_seconds)
    assert recovered.status_code != HTTPStatus.TOO_MANY_REQUESTS


async def test_using_up_one_limit_leaves_the_others_whole(
    client: AsyncClient,
) -> None:
    for method, path, payload, capacity, _ in _LIMITS:
        for _ in range(capacity):
            response = await client.request(method, path, json=payload)
            assert response.status_code != HTTPStatus.TOO_MANY_REQUESTS, path


@pytest.mark.parametrize(
    ("path", "other_fields", "capacity"),
    [
        pytest.param(
            "/auth/login-options", {}, _LOGIN_OPTIONS_CAPACITY, id="login-options"
        ),
        # The key of the registered user: its logins succeed, the others fail.
        pytest.param(
            "/auth/login",
            {"authentication_key": DEFAULT_AUTHENTICATION_KEY},
            _LOGIN_CAPACITY,
            id="login",
        ),
    ],
)
async def test_the_rejection_of_a_registered_and_an_unknown_user_is_identical(
    session_factory: async_sessionmaker[AsyncSession],
    create_registered_user: CreateRegisteredUser,
    path: str,
    other_fields: dict[str, str],
    capacity: int,
) -> None:
    await create_registered_user()
    rejections = []

    # One client each: both usernames reach the limit from the same starting point.
    for username_hash in (EXISTING_USER_LOOKUP_VALUE, UNKNOWN_USERNAME_HASH):
        payload = {"username_hash": username_hash, **other_fields}
        async with api_client(session_factory) as client:
            for _ in range(capacity):
                await client.post(path, json=payload)
            rejections.append(await client.post(path, json=payload))

    registered, unknown = rejections
    assert registered.status_code == HTTPStatus.TOO_MANY_REQUESTS
    assert unknown.status_code == registered.status_code
    assert unknown.content == registered.content
    assert unknown.headers.multi_items() == registered.headers.multi_items()


async def test_a_rejected_registration_creates_no_user(
    client: AsyncClient, rate_limit_clock: FakeMonotonicClock
) -> None:
    for _ in range(_REGISTRATION_CAPACITY):
        await client.post("/users", json={})

    rejected = await client.post("/users", json=valid_register_payload())
    rate_limit_clock.advance(seconds=_REGISTRATION_PERIOD_SECONDS)
    repeated = await client.post("/users", json=valid_register_payload())

    assert rejected.status_code == HTTPStatus.TOO_MANY_REQUESTS
    assert repeated.status_code == HTTPStatus.CREATED
