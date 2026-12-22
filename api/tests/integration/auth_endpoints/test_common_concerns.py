import logging
import socket
from collections.abc import AsyncGenerator, Awaitable, Callable
from datetime import UTC, datetime, timedelta
from http import HTTPStatus
from typing import Any, cast

import pytest
from httpx import AsyncClient, Response
from sqlalchemy import URL, make_url, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from babylon.auth.domain.value_objects import UserId
from babylon.auth.infrastructure.crypto.sha256_session_token_service import (
    Sha256SessionTokenService,
)
from babylon.auth.infrastructure.database.models import UserModel
from babylon.auth.infrastructure.database.uow import SqlAlchemyUnitOfWork
from babylon.auth.presentation.error_details import AUTH_ERROR_DETAILS
from tests.fake_clock import FakeClock
from tests.integration.factories import (
    DEFAULT_AUTHENTICATION_KEY,
    EXISTING_USER_LOOKUP_VALUE,
    NEW_AUTHENTICATION_KEY,
    compute_test_username_index,
    sensitive_values,
)
from tests.integration.persistence import store_session_with_token

from .api_requests import (
    NON_CANONICAL_AUTHENTICATION_KEY,
    OTHER_AUTHENTICATION_KEY,
    UNKNOWN_USERNAME_HASH,
    UNSTORED_SESSION_TOKEN,
    WRONG_SCHEME_HEADER,
    bearer,
    delete_session,
    post_login,
    post_login_options,
    put_rotation,
    valid_register_payload,
    valid_rotate_payload,
)
from .conftest import AuthenticatedUser, CreateRegisteredUser, api_client

# Well-formed Base64 of 32 bytes whose last character has the unused bits set.
NON_CANONICAL_SESSION_TOKEN = "A" * 42 + "B="

# The endpoints that require a session: they must all reject a bad one alike.
_SessionEndpoint = Callable[[AsyncClient, dict[str, str]], Awaitable[Response]]
_SESSION_ENDPOINTS = [
    pytest.param(put_rotation, id="rotation"),
    pytest.param(delete_session, id="logout"),
]

_RejectedSessionSetup = Callable[
    [AsyncClient, SqlAlchemyUnitOfWork, AuthenticatedUser],
    Awaitable[dict[str, str]],
]


def _sends(headers: dict[str, str]) -> _RejectedSessionSetup:
    """Reject by presenting these headers as they are."""

    async def setup(
        _client: AsyncClient,
        _uow: SqlAlchemyUnitOfWork,
        _authenticated_user: AuthenticatedUser,
    ) -> dict[str, str]:
        return headers

    return setup


def _sends_a_stored_session(
    *, issued_ago: timedelta, last_used_ago: timedelta
) -> _RejectedSessionSetup:
    """Reject by presenting the token of a stored session that has expired."""

    async def setup(
        _client: AsyncClient,
        uow: SqlAlchemyUnitOfWork,
        authenticated_user: AuthenticatedUser,
    ) -> dict[str, str]:
        now = datetime.now(UTC)
        token, _ = await store_session_with_token(
            uow,
            authenticated_user.user,
            issued_at=now - issued_ago,
            last_used_at=now - last_used_ago,
        )
        return bearer(token.value)

    return setup


async def _sends_a_revoked_session(
    client: AsyncClient,
    _uow: SqlAlchemyUnitOfWork,
    authenticated_user: AuthenticatedUser,
) -> dict[str, str]:
    """Reject by presenting the token of a session that logged out."""
    await delete_session(client, authenticated_user.headers)
    return authenticated_user.headers


_REJECTED_SESSION_CASES = [
    pytest.param(_sends({}), id="no-header"),
    pytest.param(_sends(WRONG_SCHEME_HEADER), id="basic-scheme"),
    pytest.param(_sends({"Authorization": "Bearer"}), id="bearer-without-value"),
    pytest.param(_sends({"Authorization": "Bearer "}), id="bearer-with-blank-value"),
    pytest.param(_sends(bearer("not-a-token")), id="malformed-token"),
    pytest.param(_sends(bearer(NON_CANONICAL_SESSION_TOKEN)), id="non-canonical-token"),
    pytest.param(_sends(bearer(UNSTORED_SESSION_TOKEN)), id="unknown-token"),
    pytest.param(
        _sends_a_stored_session(
            issued_ago=timedelta(hours=1), last_used_ago=timedelta(minutes=16)
        ),
        id="idle-expired-session",
    ),
    pytest.param(
        _sends_a_stored_session(
            issued_ago=timedelta(hours=5), last_used_ago=timedelta(seconds=10)
        ),
        id="absolute-expired-session",
    ),
    pytest.param(_sends_a_revoked_session, id="revoked-session"),
]


class TestSessionRejection:
    """Every endpoint that requires a session refuses a bad one the same way."""

    @pytest.mark.parametrize("send_request", _SESSION_ENDPOINTS)
    @pytest.mark.parametrize("prepare_headers", _REJECTED_SESSION_CASES)
    async def test_a_request_without_a_valid_session_is_rejected_uniformly(
        self,
        client: AsyncClient,
        uow: SqlAlchemyUnitOfWork,
        authenticated_user: AuthenticatedUser,
        send_request: _SessionEndpoint,
        prepare_headers: _RejectedSessionSetup,
    ) -> None:
        headers = await prepare_headers(client, uow, authenticated_user)
        without_session = await send_request(client, {})

        response = await send_request(client, headers)

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert response.json() == {
            "code": "INVALID_SESSION",
            "detail": AUTH_ERROR_DETAILS["INVALID_SESSION"],
        }
        assert response.headers["WWW-Authenticate"] == "Bearer"
        assert response.content == without_session.content
        assert response.headers == without_session.headers


async def _probe_session(client: AsyncClient, token: str) -> Response:
    """Use a session without changing anything but its last use.

    The request is refused for its wrong current key, but only after the session
    authenticated: INVALID_CREDENTIALS means the session was accepted, and
    INVALID_SESSION that it was not.
    """
    return await put_rotation(
        client, bearer(token), current_authentication_key=OTHER_AUTHENTICATION_KEY
    )


class TestSessionUseRecording:
    """Accepted requests keep a session alive past the idle timeout."""

    async def test_a_recorded_use_keeps_an_idle_session_alive(
        self,
        client: AsyncClient,
        uow: SqlAlchemyUnitOfWork,
        clock: FakeClock,
        create_registered_user: CreateRegisteredUser,
    ) -> None:
        user = await create_registered_user()
        token, _ = await store_session_with_token(uow, user, issued_at=clock.now())

        # Every gap is under the idle timeout, but the total is well over it.
        for _ in range(3):
            clock.advance(timedelta(minutes=10))
            response = await _probe_session(client, token.value)
            assert response.json()["code"] == "INVALID_CREDENTIALS"


class TestSessionTokenConfidentiality:
    """The session token never reaches logs or error responses."""

    @pytest.mark.parametrize("send_request", _SESSION_ENDPOINTS)
    async def test_the_token_is_neither_logged_nor_echoed(
        self,
        client: AsyncClient,
        create_registered_user: CreateRegisteredUser,
        caplog: pytest.LogCaptureFixture,
        send_request: _SessionEndpoint,
    ) -> None:
        await create_registered_user()
        with caplog.at_level(logging.DEBUG):
            login = await post_login(
                client, EXISTING_USER_LOOKUP_VALUE, DEFAULT_AUTHENTICATION_KEY
            )
            token = login.json()["session_token"]
            responses = [
                await send_request(client, bearer(token)),
                await send_request(client, bearer(token)),
                await send_request(client, bearer(NON_CANONICAL_SESSION_TOKEN)),
            ]

        assert [response.status_code for response in responses] == [
            HTTPStatus.NO_CONTENT,
            HTTPStatus.UNAUTHORIZED,
            HTTPStatus.UNAUTHORIZED,
        ]
        for secret in (token, NON_CANONICAL_SESSION_TOKEN):
            assert secret not in caplog.text
            assert all(secret not in response.text for response in responses)


class TestUsernameBlindIndex:
    """The server stores and queries only the keyed index of the lookup value."""

    async def test_a_registration_stores_the_keyed_index_and_not_the_lookup_value(
        self, client: AsyncClient, db_session: AsyncSession
    ) -> None:
        payload = valid_register_payload(username_hash=EXISTING_USER_LOOKUP_VALUE)

        response = await client.post("/users", json=payload)

        assert response.status_code == HTTPStatus.CREATED
        stored_indexes = (
            await db_session.scalars(select(UserModel.username_index))
        ).all()
        assert stored_indexes == [
            compute_test_username_index(EXISTING_USER_LOOKUP_VALUE).value
        ]
        assert EXISTING_USER_LOOKUP_VALUE not in stored_indexes

    async def test_a_user_stored_under_the_raw_lookup_value_is_not_found(
        self,
        client: AsyncClient,
        create_registered_user: CreateRegisteredUser,
    ) -> None:
        """A row keyed by the client value, as before ADR-009, must not match."""
        await create_registered_user(username_index=EXISTING_USER_LOOKUP_VALUE)

        response = await post_login(
            client, EXISTING_USER_LOOKUP_VALUE, DEFAULT_AUTHENTICATION_KEY
        )

        assert response.status_code == HTTPStatus.UNAUTHORIZED

    async def test_the_lookup_value_and_the_index_are_neither_logged_nor_echoed(
        self, client: AsyncClient, caplog: pytest.LogCaptureFixture
    ) -> None:
        payload = valid_register_payload(username_hash=EXISTING_USER_LOOKUP_VALUE)

        with caplog.at_level(logging.DEBUG):
            responses = [
                await client.post("/users", json=payload),
                await client.post("/users", json=payload),
                await post_login_options(client, EXISTING_USER_LOOKUP_VALUE),
                await post_login(
                    client, EXISTING_USER_LOOKUP_VALUE, payload["authentication_key"]
                ),
                await post_login(
                    client, EXISTING_USER_LOOKUP_VALUE, OTHER_AUTHENTICATION_KEY
                ),
                await post_login_options(client, UNKNOWN_USERNAME_HASH),
                await post_login(
                    client, UNKNOWN_USERNAME_HASH, payload["authentication_key"]
                ),
            ]

        assert [response.status_code for response in responses] == [
            HTTPStatus.CREATED,
            HTTPStatus.CONFLICT,
            HTTPStatus.OK,
            HTTPStatus.OK,
            HTTPStatus.UNAUTHORIZED,
            HTTPStatus.OK,
            HTTPStatus.UNAUTHORIZED,
        ]
        for lookup_value in (EXISTING_USER_LOOKUP_VALUE, UNKNOWN_USERNAME_HASH):
            username_index = compute_test_username_index(lookup_value).value
            for username_value in (lookup_value, username_index):
                assert username_value not in caplog.text
                for response in responses:
                    assert username_value not in response.text


class TestAuthenticationKeyConfidentiality:
    """The Authentication Key is a live credential: whoever reads it can log in."""

    @pytest.mark.parametrize(
        ("method", "path", "payload"),
        [
            pytest.param(
                "POST",
                "/auth/login",
                {
                    "username_hash": UNKNOWN_USERNAME_HASH,
                    "authentication_key": NON_CANONICAL_AUTHENTICATION_KEY,
                },
                id="login",
            ),
            pytest.param(
                "POST",
                "/users",
                valid_register_payload(
                    authentication_key=NON_CANONICAL_AUTHENTICATION_KEY
                ),
                id="registration",
            ),
            pytest.param(
                "PUT",
                "/users/me/credentials",
                valid_rotate_payload(
                    current_authentication_key=NON_CANONICAL_AUTHENTICATION_KEY
                ),
                id="rotation-current-key",
            ),
            pytest.param(
                "PUT",
                "/users/me/credentials",
                valid_rotate_payload(
                    new_authentication_key=NON_CANONICAL_AUTHENTICATION_KEY
                ),
                id="rotation-new-key",
            ),
        ],
    )
    async def test_a_malformed_key_is_neither_logged_nor_echoed(
        self,
        client: AsyncClient,
        authenticated_user: AuthenticatedUser,
        caplog: pytest.LogCaptureFixture,
        method: str,
        path: str,
        payload: dict[str, Any],
    ) -> None:
        with caplog.at_level(logging.DEBUG):
            response = await client.request(
                method, path, json=payload, headers=authenticated_user.headers
            )

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert NON_CANONICAL_AUTHENTICATION_KEY not in response.text
        assert NON_CANONICAL_AUTHENTICATION_KEY not in caplog.text

    async def test_the_key_of_a_registration_is_neither_logged_nor_echoed(
        self, client: AsyncClient, caplog: pytest.LogCaptureFixture
    ) -> None:
        with caplog.at_level(logging.DEBUG):
            accepted = await client.post("/users", json=valid_register_payload())
            conflict = await client.post("/users", json=valid_register_payload())

        assert accepted.status_code == HTTPStatus.CREATED
        assert conflict.status_code == HTTPStatus.CONFLICT
        assert DEFAULT_AUTHENTICATION_KEY not in caplog.text
        assert DEFAULT_AUTHENTICATION_KEY not in accepted.text
        assert DEFAULT_AUTHENTICATION_KEY not in conflict.text

    async def test_the_key_of_a_login_is_neither_logged_nor_echoed(
        self,
        client: AsyncClient,
        create_registered_user: CreateRegisteredUser,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        await create_registered_user()

        with caplog.at_level(logging.DEBUG):
            accepted = await post_login(
                client, EXISTING_USER_LOOKUP_VALUE, DEFAULT_AUTHENTICATION_KEY
            )
            wrong_key = await post_login(
                client, EXISTING_USER_LOOKUP_VALUE, OTHER_AUTHENTICATION_KEY
            )
            unknown_user = await post_login(
                client, UNKNOWN_USERNAME_HASH, OTHER_AUTHENTICATION_KEY
            )

        assert accepted.status_code == HTTPStatus.OK
        assert wrong_key.status_code == HTTPStatus.UNAUTHORIZED
        assert unknown_user.status_code == HTTPStatus.UNAUTHORIZED
        for key in (DEFAULT_AUTHENTICATION_KEY, OTHER_AUTHENTICATION_KEY):
            assert key not in caplog.text
            for response in (accepted, wrong_key, unknown_user):
                assert key not in response.text

    async def test_the_keys_of_a_rotation_are_neither_logged_nor_echoed(
        self,
        client: AsyncClient,
        authenticated_user: AuthenticatedUser,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        with caplog.at_level(logging.DEBUG):
            wrong_key = await put_rotation(
                client,
                authenticated_user.headers,
                current_authentication_key=OTHER_AUTHENTICATION_KEY,
            )
            accepted = await put_rotation(client, authenticated_user.headers)

        assert wrong_key.status_code == HTTPStatus.UNAUTHORIZED
        assert accepted.status_code == HTTPStatus.NO_CONTENT
        for key in (
            DEFAULT_AUTHENTICATION_KEY,
            OTHER_AUTHENTICATION_KEY,
            NEW_AUTHENTICATION_KEY,
        ):
            assert key not in caplog.text
            for response in (wrong_key, accepted):
                assert key not in response.text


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
        corrupt_user_record: Callable[[UserId], Awaitable[None]],
        caplog: pytest.LogCaptureFixture,
        method: str,
        path: str,
        payload: dict[str, Any],
    ) -> None:
        existing_user = await create_registered_user()
        token, _ = await store_session_with_token(
            uow, existing_user, issued_at=datetime.now(UTC)
        )
        await corrupt_user_record(existing_user.id)

        with caplog.at_level(logging.DEBUG):
            response = await non_raising_client.request(
                method, path, json=payload, headers=bearer(token.value)
            )

        assert response.status_code == HTTPStatus.INTERNAL_SERVER_ERROR
        assert response.json()["code"] == "INTERNAL_SERVER_ERROR"
        assert "KdfConfiguration" not in response.text
        error_records = [r for r in caplog.records if r.levelno == logging.ERROR]
        assert len(error_records) == 1
        # The log carries the full traceback, including the chained cause.
        assert "CorruptedRecordError" in caplog.text
        for secret in (
            *sensitive_values(existing_user),
            EXISTING_USER_LOOKUP_VALUE,
            DEFAULT_AUTHENTICATION_KEY,
            NEW_AUTHENTICATION_KEY,
            token.value,
        ):
            assert secret not in caplog.text
            assert secret not in response.text

    @pytest.mark.parametrize("send_request", _SESSION_ENDPOINTS)
    async def test_a_corrupted_session_is_a_server_error_and_not_a_rejection(
        self,
        non_raising_client: AsyncClient,
        uow: SqlAlchemyUnitOfWork,
        create_registered_user: CreateRegisteredUser,
        corrupt_stored_sessions: Callable[[], Awaitable[None]],
        caplog: pytest.LogCaptureFixture,
        send_request: _SessionEndpoint,
    ) -> None:
        """A 401 would pass the corruption off as a session that ended."""
        existing_user = await create_registered_user()
        token, _ = await store_session_with_token(
            uow, existing_user, issued_at=datetime.now(UTC)
        )
        await corrupt_stored_sessions()

        with caplog.at_level(logging.DEBUG):
            response = await send_request(non_raising_client, bearer(token.value))

        assert response.status_code == HTTPStatus.INTERNAL_SERVER_ERROR
        assert response.json()["code"] == "INTERNAL_SERVER_ERROR"
        assert "CorruptedRecordError" in caplog.text
        assert token.value not in caplog.text
        assert token.value not in response.text


class TestUnparsableBody:
    """Every endpoint that takes a body refuses one that is not JSON the same way."""

    @pytest.mark.parametrize(
        ("method", "path"),
        [
            pytest.param("POST", "/auth/login-options", id="login-options"),
            pytest.param("POST", "/auth/login", id="login"),
            pytest.param("POST", "/users", id="registration"),
            pytest.param("PUT", "/users/me/credentials", id="rotation"),
        ],
    )
    async def test_a_body_that_is_not_json_is_a_validation_error(
        self,
        client: AsyncClient,
        authenticated_user: AuthenticatedUser,
        method: str,
        path: str,
    ) -> None:
        response = await client.request(
            method,
            path,
            content="{bad-json",
            headers={"Content-Type": "application/json", **authenticated_user.headers},
        )

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert response.json()["code"] == "VALIDATION_ERROR"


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

    @pytest.mark.parametrize(
        ("method", "path", "payload"),
        [
            pytest.param(
                "POST",
                "/auth/login-options",
                {"username_hash": UNKNOWN_USERNAME_HASH},
                id="login-options",
            ),
            pytest.param(
                "POST",
                "/auth/login",
                {
                    "username_hash": UNKNOWN_USERNAME_HASH,
                    "authentication_key": DEFAULT_AUTHENTICATION_KEY,
                },
                id="login",
            ),
            pytest.param("POST", "/users", valid_register_payload(), id="registration"),
            pytest.param(
                "PUT", "/users/me/credentials", valid_rotate_payload(), id="rotation"
            ),
            pytest.param("DELETE", "/auth/session", None, id="logout"),
        ],
    )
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
