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
    post_login,
    put_rotation,
    valid_register_payload,
)
from .conftest import AuthenticatedUser, CreateRegisteredUser, api_client

_REGISTRATION_CAPACITY = 10
_REGISTRATION_PERIOD_SECONDS = 360
_LOGIN_OPTIONS_CAPACITY = 30
_LOGIN_CAPACITY = 10


@pytest.mark.parametrize(
    ("method", "path", "payload", "served_status", "capacity", "period_seconds"),
    [
        pytest.param(
            "POST",
            "/users",
            {},
            HTTPStatus.UNPROCESSABLE_CONTENT,
            10,
            360,
            id="registration",
        ),
        pytest.param(
            "POST",
            "/auth/login-options",
            {},
            HTTPStatus.UNPROCESSABLE_CONTENT,
            30,
            2,
            id="login-options",
        ),
        pytest.param(
            "POST",
            "/auth/login",
            {},
            HTTPStatus.UNPROCESSABLE_CONTENT,
            10,
            60,
            id="login",
        ),
        pytest.param(
            "PUT",
            "/users/me/credentials",
            {},
            HTTPStatus.UNAUTHORIZED,
            10,
            60,
            id="rotation",
        ),
        pytest.param(
            "DELETE",
            "/auth/session",
            None,
            HTTPStatus.UNAUTHORIZED,
            60,
            1,
            id="any-other-request",
        ),
    ],
)
async def test_a_client_is_allowed_a_burst_and_then_one_request_per_period(
    client: AsyncClient,
    rate_limit_clock: FakeMonotonicClock,
    method: str,
    path: str,
    payload: dict[str, Any] | None,
    served_status: HTTPStatus,
    capacity: int,
    period_seconds: int,
) -> None:
    for _ in range(capacity):
        response = await client.request(method, path, json=payload)
        assert response.status_code == served_status

    rejected = await client.request(method, path, json=payload)
    rate_limit_clock.advance(seconds=period_seconds - 1)
    too_early = await client.request(method, path, json=payload)
    rate_limit_clock.advance(seconds=1)
    on_time = await client.request(method, path, json=payload)
    next_one = await client.request(method, path, json=payload)

    assert rejected.status_code == HTTPStatus.TOO_MANY_REQUESTS
    assert rejected.json()["code"] == "TOO_MANY_REQUESTS"
    assert rejected.headers["Retry-After"] == str(period_seconds)
    assert too_early.status_code == HTTPStatus.TOO_MANY_REQUESTS
    assert on_time.status_code == served_status
    assert next_one.status_code == HTTPStatus.TOO_MANY_REQUESTS


async def test_using_up_one_limit_leaves_the_others_whole(
    client: AsyncClient,
) -> None:
    unprocessable = HTTPStatus.UNPROCESSABLE_CONTENT
    unauthorized = HTTPStatus.UNAUTHORIZED
    limits: list[tuple[str, str, dict[str, Any] | None, HTTPStatus, int]] = [
        ("POST", "/users", {}, unprocessable, _REGISTRATION_CAPACITY),
        ("POST", "/auth/login-options", {}, unprocessable, _LOGIN_OPTIONS_CAPACITY),
        ("POST", "/auth/login", {}, unprocessable, _LOGIN_CAPACITY),
        ("PUT", "/users/me/credentials", {}, unauthorized, 10),
        ("DELETE", "/auth/session", None, unauthorized, 60),
    ]

    for method, path, payload, served_status, capacity in limits:
        for _ in range(capacity):
            response = await client.request(method, path, json=payload)
            assert response.status_code == served_status, path
        rejected = await client.request(method, path, json=payload)
        assert rejected.status_code == HTTPStatus.TOO_MANY_REQUESTS, path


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


async def test_a_used_up_login_limit_does_not_stop_a_rotation(
    client: AsyncClient, authenticated_user: AuthenticatedUser
) -> None:
    for _ in range(_LOGIN_CAPACITY):
        await client.post("/auth/login", json={})
    login = await post_login(
        client, EXISTING_USER_LOOKUP_VALUE, DEFAULT_AUTHENTICATION_KEY
    )

    rotation = await put_rotation(client, authenticated_user.headers)

    assert login.status_code == HTTPStatus.TOO_MANY_REQUESTS
    assert rotation.status_code == HTTPStatus.NO_CONTENT
