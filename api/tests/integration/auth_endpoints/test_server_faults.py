import logging
import socket
from collections.abc import AsyncGenerator, Callable
from datetime import UTC, datetime
from http import HTTPStatus
from typing import Any, cast

import pytest
from httpx import AsyncClient
from sqlalchemy import URL, make_url
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from babylon.auth.infrastructure.crypto.sha256_session_token_service import (
    Sha256SessionTokenService,
)
from babylon.auth.infrastructure.database.uow import SqlAlchemyUnitOfWork
from tests.integration.factories import (
    DEFAULT_AUTHENTICATION_KEY,
    EXISTING_USER_LOOKUP_VALUE,
    NEW_AUTHENTICATION_KEY,
    sensitive_values,
)
from tests.integration.persistence import (
    corrupt_stored_sessions,
    corrupt_user_record,
    store_session_with_token,
)

from .api_requests import (
    EVERY_ENDPOINT,
    SESSION_ENDPOINTS,
    UNKNOWN_USERNAME_HASH,
    SessionEndpoint,
    bearer,
    post_login_options,
    valid_rotate_payload,
)
from .conftest import CreateRegisteredUser, api_client


@pytest.fixture
async def non_raising_client(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncGenerator[AsyncClient]:
    """Provide a client that returns the 500 response instead of re-raising.

    Starlette re-raises unhandled exceptions after sending the 500 response, which
    the default ASGITransport would propagate into the test.
    """
    async with api_client(session_factory, raise_app_exceptions=False) as test_client:
        yield test_client


class TestCorruptedRecord:
    """A stored row that violates domain rules is a server fault, not a client one."""

    @pytest.mark.parametrize(
        ("method", "path", "payload"),
        [
            pytest.param(
                "POST",
                "/auth/login-options",
                {"username_hash": EXISTING_USER_LOOKUP_VALUE},
                id="login-options",
            ),
            pytest.param(
                "POST",
                "/auth/login",
                {
                    "username_hash": EXISTING_USER_LOOKUP_VALUE,
                    "authentication_key": DEFAULT_AUTHENTICATION_KEY,
                },
                id="login",
            ),
            pytest.param(
                "PUT", "/users/me/credentials", valid_rotate_payload(), id="rotation"
            ),
        ],
    )
    async def test_a_corrupted_user_is_a_logged_server_error_that_leaks_nothing(
        self,
        non_raising_client: AsyncClient,
        uow: SqlAlchemyUnitOfWork,
        create_registered_user: CreateRegisteredUser,
        db_session: AsyncSession,
        caplog: pytest.LogCaptureFixture,
        method: str,
        path: str,
        payload: dict[str, Any],
    ) -> None:
        existing_user = await create_registered_user()
        token, _ = await store_session_with_token(
            uow, existing_user, issued_at=datetime.now(UTC)
        )
        await corrupt_user_record(db_session, existing_user.id)

        with caplog.at_level(logging.DEBUG):
            response = await non_raising_client.request(
                method, path, json=payload, headers=bearer(token.value)
            )

        assert response.status_code == HTTPStatus.INTERNAL_SERVER_ERROR
        assert response.json()["code"] == "INTERNAL_SERVER_ERROR"
        assert "KdfConfiguration" not in response.text
        assert any(r.levelno == logging.ERROR for r in caplog.records)
        # The log carries the full traceback, including the chained cause.
        assert "CorruptedRecordError" in caplog.text
        for secret in (
            *sensitive_values(existing_user),
            EXISTING_USER_LOOKUP_VALUE,
            DEFAULT_AUTHENTICATION_KEY,
            NEW_AUTHENTICATION_KEY,
            token.value,
        ):
            assert secret[:8] not in caplog.text
            assert secret[-8:] not in caplog.text
            assert secret[:8] not in response.text
            assert secret[-8:] not in response.text

    @pytest.mark.parametrize("send_request", SESSION_ENDPOINTS)
    async def test_a_corrupted_session_is_a_server_error_and_not_a_rejection(
        self,
        non_raising_client: AsyncClient,
        uow: SqlAlchemyUnitOfWork,
        create_registered_user: CreateRegisteredUser,
        db_session: AsyncSession,
        caplog: pytest.LogCaptureFixture,
        send_request: SessionEndpoint,
    ) -> None:
        """A 401 would pass the corruption off as a session that ended."""
        existing_user = await create_registered_user()
        token, _ = await store_session_with_token(
            uow, existing_user, issued_at=datetime.now(UTC)
        )
        await corrupt_stored_sessions(db_session)

        with caplog.at_level(logging.DEBUG):
            response = await send_request(non_raising_client, bearer(token.value))

        assert response.status_code == HTTPStatus.INTERNAL_SERVER_ERROR
        assert response.json()["code"] == "INTERNAL_SERVER_ERROR"
        assert "CorruptedRecordError" in caplog.text
        assert token.value[:8] not in caplog.text
        assert token.value[-8:] not in caplog.text
        assert token.value[:8] not in response.text
        assert token.value[-8:] not in response.text


_DRIVER_MESSAGE = "Connect call failed"


def _on_a_closed_port(url: URL) -> URL:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    return url.set(host="127.0.0.1", port=port)


def _with_a_wrong_password(url: URL) -> URL:
    return url.set(password=f"not-{url.password}")


class _UnreachableDatabaseSession:
    """Session stand-in for a database that refuses every connection."""

    def add(self, _instance: object) -> None:
        """Accept the instance: adding to a session never touches the network."""

    async def get(self, *_args: Any, **_kwargs: Any) -> None:
        raise _connection_refused()

    async def execute(self, *_args: Any, **_kwargs: Any) -> None:
        raise _connection_refused()

    async def flush(self) -> None:
        raise _connection_refused()

    async def commit(self) -> None:
        raise _connection_refused()

    async def rollback(self) -> None:
        """Rolling back a session that never connected succeeds.

        Failing here would hide a repository that does not translate its own
        error: leaving the unit of work would replace it with a translated one.
        """

    async def close(self) -> None:
        """Closing a session that never connected is a no-op."""

    def __getattr__(self, name: str) -> Any:
        # Fail loudly if the repository starts using a session method this
        # stand-in does not simulate, instead of surfacing a misleading 500.
        message = f"_UnreachableDatabaseSession does not simulate session.{name}"
        raise AssertionError(message)


def _connection_refused() -> ConnectionRefusedError:
    # Unwrapped, as the asyncpg dialect lets a failed connection attempt through.
    return ConnectionRefusedError(_DRIVER_MESSAGE)


@pytest.fixture
async def unreachable_database_client() -> AsyncGenerator[AsyncClient]:
    """Provide a client whose unit of work cannot reach the database."""
    async with api_client(
        lambda: cast(AsyncSession, _UnreachableDatabaseSession())
    ) as test_client:
        yield test_client


class TestDatabaseUnavailable:
    """Every endpoint reports a lost database as 503, not as a generic 500."""

    @pytest.mark.parametrize(("method", "path", "payload"), EVERY_ENDPOINT)
    async def test_an_unreachable_database_is_reported_as_503(
        self,
        unreachable_database_client: AsyncClient,
        method: str,
        path: str,
        payload: dict[str, Any] | None,
    ) -> None:
        # Well-formed, so that the session lookup is reached and fails there.
        headers = bearer(Sha256SessionTokenService().generate_token().value)

        response = await unreachable_database_client.request(
            method, path, json=payload, headers=headers
        )

        assert response.status_code == HTTPStatus.SERVICE_UNAVAILABLE
        assert response.json()["code"] == "DATABASE_UNAVAILABLE"
        assert _DRIVER_MESSAGE not in response.text

    @pytest.mark.parametrize(
        ("make_unreachable", "driver_message"),
        [
            pytest.param(_on_a_closed_port, "Connect call failed", id="closed-port"),
            pytest.param(
                _with_a_wrong_password,
                "password authentication failed",
                id="wrong-password",
            ),
        ],
    )
    async def test_a_real_connection_failure_is_reported_as_503(
        self,
        test_database_url: str,
        caplog: pytest.LogCaptureFixture,
        make_unreachable: Callable[[URL], URL],
        driver_message: str,
    ) -> None:
        engine = create_async_engine(make_unreachable(make_url(test_database_url)))

        try:
            async with api_client(async_sessionmaker(bind=engine)) as client:
                response = await post_login_options(client, UNKNOWN_USERNAME_HASH)
        finally:
            await engine.dispose()

        assert response.status_code == HTTPStatus.SERVICE_UNAVAILABLE
        assert response.json()["code"] == "DATABASE_UNAVAILABLE"
        assert driver_message not in response.text
        assert "Database unavailable: POST /auth/login-options" in caplog.text
        assert driver_message not in caplog.text
