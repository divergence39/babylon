from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from http import HTTPStatus

import pytest
from httpx import AsyncClient, Response

from babylon.auth.infrastructure.database.uow import SqlAlchemyUnitOfWork
from babylon.auth.presentation.error_details import AUTH_ERROR_DETAILS
from tests.fake_clock import FakeClock
from tests.integration.persistence import store_session_with_token

from .api_requests import (
    NON_CANONICAL_SESSION_TOKEN,
    OTHER_AUTHENTICATION_KEY,
    SESSION_ENDPOINTS,
    UNSTORED_SESSION_TOKEN,
    SessionEndpoint,
    bearer,
    delete_session,
    put_rotation,
)
from .conftest import AuthenticatedUser, CreateRegisteredUser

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


async def _sends_a_valid_token_with_another_scheme(
    _client: AsyncClient,
    _uow: SqlAlchemyUnitOfWork,
    authenticated_user: AuthenticatedUser,
) -> dict[str, str]:
    """Reject by the scheme alone: the token would be accepted as a bearer one."""
    return {"Authorization": f"Basic {authenticated_user.token}"}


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
    pytest.param(_sends_a_valid_token_with_another_scheme, id="basic-scheme"),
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

    @pytest.mark.parametrize("send_request", SESSION_ENDPOINTS)
    @pytest.mark.parametrize("prepare_headers", _REJECTED_SESSION_CASES)
    async def test_a_request_without_a_valid_session_is_rejected_uniformly(
        self,
        client: AsyncClient,
        uow: SqlAlchemyUnitOfWork,
        authenticated_user: AuthenticatedUser,
        send_request: SessionEndpoint,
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
