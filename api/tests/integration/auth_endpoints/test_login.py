import base64
from http import HTTPStatus
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from babylon.auth.infrastructure.database.models import SessionModel
from tests.integration.factories import (
    DEFAULT_AUTHENTICATION_KEY,
    EXISTING_USER_LOOKUP_VALUE,
)
from tests.integration.persistence import hash_of, read_stored_verifier

from .api_requests import (
    NON_CANONICAL_AUTHENTICATION_KEY,
    OTHER_AUTHENTICATION_KEY,
    OVERSIZED_AUTHENTICATION_KEY,
    UNKNOWN_USERNAME_HASH,
    post_login,
    valid_register_payload,
)
from .conftest import CreateRegisteredUser


async def _stored_sessions(db_session: AsyncSession) -> list[SessionModel]:
    result = await db_session.execute(select(SessionModel))
    return list(result.scalars())


class TestLogin:
    async def test_valid_credentials_get_a_session_token_that_no_cache_may_store(
        self,
        client: AsyncClient,
        create_registered_user: CreateRegisteredUser,
    ) -> None:
        await create_registered_user()

        response = await post_login(
            client, EXISTING_USER_LOOKUP_VALUE, DEFAULT_AUTHENTICATION_KEY
        )

        assert response.status_code == HTTPStatus.OK
        assert response.json().keys() == {"session_token"}
        assert response.headers["Cache-Control"] == "no-store"
        token = response.json()["session_token"]
        token_bytes = base64.b64decode(token, validate=True)
        assert len(token_bytes) == 32
        assert base64.b64encode(token_bytes).decode() == token

    async def test_a_wrong_key_is_rejected(
        self, client: AsyncClient, create_registered_user: CreateRegisteredUser
    ) -> None:
        await create_registered_user()

        response = await post_login(
            client, EXISTING_USER_LOOKUP_VALUE, OTHER_AUTHENTICATION_KEY
        )

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert response.json()["code"] == "INVALID_CREDENTIALS"
        assert response.headers["WWW-Authenticate"] == "Bearer"

    async def test_an_unknown_user_is_rejected(self, client: AsyncClient) -> None:
        response = await post_login(
            client, UNKNOWN_USERNAME_HASH, DEFAULT_AUTHENTICATION_KEY
        )

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert response.json()["code"] == "INVALID_CREDENTIALS"
        assert response.headers["WWW-Authenticate"] == "Bearer"

    async def test_an_unknown_user_and_a_wrong_key_get_the_same_rejection(
        self,
        client: AsyncClient,
        create_registered_user: CreateRegisteredUser,
    ) -> None:
        """Any difference would tell an attacker which usernames exist."""
        await create_registered_user()

        wrong_key = await post_login(
            client, EXISTING_USER_LOOKUP_VALUE, OTHER_AUTHENTICATION_KEY
        )
        unknown_user = await post_login(
            client, UNKNOWN_USERNAME_HASH, OTHER_AUTHENTICATION_KEY
        )

        assert wrong_key.status_code == HTTPStatus.UNAUTHORIZED
        assert unknown_user.status_code == wrong_key.status_code
        assert unknown_user.content == wrong_key.content
        assert unknown_user.headers == wrong_key.headers

    async def test_a_verifier_read_from_the_database_is_rejected(
        self,
        client: AsyncClient,
        db_session: AsyncSession,
    ) -> None:
        """Issue #32: a database dump must not be enough to log in (pass-the-hash)."""
        payload = valid_register_payload()
        registration = await client.post("/users", json=payload)
        assert registration.status_code == HTTPStatus.CREATED
        stored_verifier = await read_stored_verifier(
            db_session, payload["username_hash"]
        )

        response = await post_login(client, payload["username_hash"], stored_verifier)

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert response.json()["code"] == "INVALID_CREDENTIALS"

    async def test_the_rejection_of_a_malformed_key_does_not_reveal_who_exists(
        self,
        client: AsyncClient,
        create_registered_user: CreateRegisteredUser,
    ) -> None:
        await create_registered_user()

        existing_user = await post_login(
            client, EXISTING_USER_LOOKUP_VALUE, NON_CANONICAL_AUTHENTICATION_KEY
        )
        unknown_user = await post_login(
            client, UNKNOWN_USERNAME_HASH, NON_CANONICAL_AUTHENTICATION_KEY
        )

        assert existing_user.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert unknown_user.status_code == existing_user.status_code
        assert unknown_user.content == existing_user.content
        assert unknown_user.headers == existing_user.headers

    @pytest.mark.parametrize(
        "invalid_request_data",
        [
            pytest.param({}, id="empty-body"),
            pytest.param(
                {
                    "username_hash": "",
                    "authentication_key": DEFAULT_AUTHENTICATION_KEY,
                },
                id="username-hash-empty",
            ),
            pytest.param(
                {"username_hash": UNKNOWN_USERNAME_HASH, "authentication_key": ""},
                id="key-empty",
            ),
            pytest.param(
                {
                    "username_hash": UNKNOWN_USERNAME_HASH,
                    "authentication_key": OVERSIZED_AUTHENTICATION_KEY,
                },
                id="key-oversized",
            ),
            pytest.param(
                {
                    "username_hash": UNKNOWN_USERNAME_HASH,
                    "authentication_key": NON_CANONICAL_AUTHENTICATION_KEY,
                },
                id="key-non-canonical",
            ),
        ],
    )
    async def test_an_invalid_request_is_a_validation_error(
        self, client: AsyncClient, invalid_request_data: dict[str, Any]
    ) -> None:
        response = await client.post("/auth/login", json=invalid_request_data)

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert response.json()["code"] == "VALIDATION_ERROR"


class TestLoginSession:
    """Logging in opens a session whose token the client holds and the server hashes."""

    async def test_the_database_holds_only_the_hash_of_the_returned_token(
        self,
        client: AsyncClient,
        db_session: AsyncSession,
        create_registered_user: CreateRegisteredUser,
    ) -> None:
        existing_user = await create_registered_user()

        response = await post_login(
            client, EXISTING_USER_LOOKUP_VALUE, DEFAULT_AUTHENTICATION_KEY
        )

        token = response.json()["session_token"]
        (stored,) = await _stored_sessions(db_session)
        assert stored.user_id == existing_user.id.value
        assert stored.token_hash == hash_of(token)
        row_values = (stored.token_hash, str(stored.user_id), str(stored.issued_at))
        assert all(token not in value for value in row_values)

    @pytest.mark.parametrize(
        ("lookup_value", "authentication_key"),
        [
            pytest.param(
                EXISTING_USER_LOOKUP_VALUE, OTHER_AUTHENTICATION_KEY, id="wrong-key"
            ),
            pytest.param(
                UNKNOWN_USERNAME_HASH, DEFAULT_AUTHENTICATION_KEY, id="unknown-user"
            ),
        ],
    )
    async def test_a_rejected_login_opens_no_session(
        self,
        client: AsyncClient,
        db_session: AsyncSession,
        create_registered_user: CreateRegisteredUser,
        lookup_value: str,
        authentication_key: str,
    ) -> None:
        await create_registered_user()

        response = await post_login(client, lookup_value, authentication_key)

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert await _stored_sessions(db_session) == []
