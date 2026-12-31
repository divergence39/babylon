from http import HTTPStatus

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from starlette.datastructures import State

from babylon.main import app
from babylon.shared.presentation.lifespan import lifespan
from tests.settings_environment import set_settings_environment

from .auth_endpoints.api_requests import UNKNOWN_USERNAME_HASH, post_login_options


async def test_the_application_serves_a_request_with_its_own_dependencies(
    test_database_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The endpoint tests replace the dependencies that read what startup stores."""
    set_settings_environment(monkeypatch, database_url=test_database_url)
    # The application is shared by the whole process: leave its state as it was.
    monkeypatch.setattr(app, "state", State())

    async with (
        app.router.lifespan_context(app),
        AsyncClient(
            transport=ASGITransport(app=app), base_url="http://testserver"
        ) as client,
    ):
        response = await post_login_options(client, UNKNOWN_USERNAME_HASH)

    assert response.status_code == HTTPStatus.OK


async def test_the_application_limits_requests_with_its_own_rate_limiter(
    test_database_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    set_settings_environment(monkeypatch, database_url=test_database_url)
    # The application is shared by the whole process: leave its state as it was.
    monkeypatch.setattr(app, "state", State())

    async with (
        app.router.lifespan_context(app),
        AsyncClient(
            transport=ASGITransport(app=app), base_url="http://testserver"
        ) as client,
    ):
        # Registration recovers so slowly that real time cannot interfere.
        for _ in range(10):
            served = await client.post("/users", json={})
            assert served.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        rejected = await client.post("/users", json={})

    assert rejected.status_code == HTTPStatus.TOO_MANY_REQUESTS


async def test_database_errors_do_not_expose_bound_parameters(
    test_database_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SQLAlchemy appends bound parameters to errors, and they may be secrets."""
    set_settings_environment(monkeypatch, database_url=test_database_url)
    sensitive_value = "qx7-credential-hash-zk9"
    app = FastAPI()

    async with lifespan(app), app.state.session_factory() as session:
        with pytest.raises(DBAPIError) as error_info:
            await session.execute(
                # The server error does not echo the value, isolating SQLAlchemy.
                text("SELECT CAST(:value AS text), 1 / 0"),
                {"value": sensitive_value},
            )

    assert sensitive_value[:4] not in str(error_info.value)
    assert sensitive_value[-4:] not in str(error_info.value)
