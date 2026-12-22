from datetime import timedelta
from http import HTTPStatus

from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from tests.fake_clock import FakeClock
from tests.integration.factories import (
    DEFAULT_AUTHENTICATION_KEY,
    EXISTING_USER_LOOKUP_VALUE,
)
from tests.integration.persistence import hash_of, read_stored_token_hashes

from .api_requests import (
    UNSTORED_SESSION_TOKEN,
    bearer,
    delete_session,
    post_login,
    put_rotation,
)
from .conftest import AuthenticatedUser


class TestLogout:
    async def test_a_logout_returns_no_content_and_deletes_the_session(
        self,
        client: AsyncClient,
        db_session: AsyncSession,
        authenticated_user: AuthenticatedUser,
    ) -> None:
        response = await delete_session(client, authenticated_user.headers)

        assert response.status_code == HTTPStatus.NO_CONTENT
        assert response.content == b""
        assert await read_stored_token_hashes(db_session) == set()

    async def test_a_logout_keeps_the_other_sessions_of_the_user(
        self,
        client: AsyncClient,
        db_session: AsyncSession,
        authenticated_user: AuthenticatedUser,
    ) -> None:
        second_login = await post_login(
            client, EXISTING_USER_LOOKUP_VALUE, DEFAULT_AUTHENTICATION_KEY
        )
        second_token = second_login.json()["session_token"]

        await delete_session(client, authenticated_user.headers)

        assert await read_stored_token_hashes(db_session) == {hash_of(second_token)}
        still_valid = await put_rotation(client, bearer(second_token))
        assert still_valid.status_code == HTTPStatus.NO_CONTENT

    async def test_a_logout_that_also_records_a_use_deletes_the_session(
        self,
        client: AsyncClient,
        db_session: AsyncSession,
        clock: FakeClock,
        authenticated_user: AuthenticatedUser,
    ) -> None:
        # Past the recording interval, so the request records a use before it
        # logs out, in the same unit of work.
        clock.advance(timedelta(minutes=2))

        response = await delete_session(client, authenticated_user.headers)

        assert response.status_code == HTTPStatus.NO_CONTENT
        assert await read_stored_token_hashes(db_session) == set()

    async def test_a_rejected_logout_deletes_no_session(
        self,
        client: AsyncClient,
        db_session: AsyncSession,
        authenticated_user: AuthenticatedUser,
    ) -> None:
        response = await delete_session(client, bearer(UNSTORED_SESSION_TOKEN))

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert await read_stored_token_hashes(db_session) == {
            hash_of(authenticated_user.token)
        }
