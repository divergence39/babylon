import logging
from http import HTTPStatus
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from babylon.auth.infrastructure.database.models import UserModel
from tests.integration.factories import (
    DEFAULT_AUTHENTICATION_KEY,
    EXISTING_USER_LOOKUP_VALUE,
    NEW_AUTHENTICATION_KEY,
    compute_test_username_index,
)

from .api_requests import (
    NON_CANONICAL_AUTHENTICATION_KEY,
    NON_CANONICAL_SESSION_TOKEN,
    OTHER_AUTHENTICATION_KEY,
    SESSION_ENDPOINTS,
    UNKNOWN_USERNAME_HASH,
    SessionEndpoint,
    bearer,
    post_login,
    post_login_options,
    put_rotation,
    valid_register_payload,
    valid_rotate_payload,
)
from .conftest import AuthenticatedUser, CreateRegisteredUser

# Part of a credential is a leak too, so both ends of each one are looked for.
# Eight characters: four could turn up by chance in a long log.


class TestSessionTokenConfidentiality:
    """The session token never reaches logs or error responses."""

    @pytest.mark.parametrize("send_request", SESSION_ENDPOINTS)
    async def test_the_token_is_neither_logged_nor_echoed(
        self,
        client: AsyncClient,
        create_registered_user: CreateRegisteredUser,
        caplog: pytest.LogCaptureFixture,
        send_request: SessionEndpoint,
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
            assert secret[:8] not in caplog.text
            assert secret[-8:] not in caplog.text
            assert all(secret[:8] not in response.text for response in responses)
            assert all(secret[-8:] not in response.text for response in responses)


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
                assert username_value[:8] not in caplog.text
                assert username_value[-8:] not in caplog.text
                for response in responses:
                    assert username_value[:8] not in response.text
                    assert username_value[-8:] not in response.text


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
        assert NON_CANONICAL_AUTHENTICATION_KEY[:8] not in response.text
        assert NON_CANONICAL_AUTHENTICATION_KEY[-8:] not in response.text
        assert NON_CANONICAL_AUTHENTICATION_KEY[:8] not in caplog.text
        assert NON_CANONICAL_AUTHENTICATION_KEY[-8:] not in caplog.text

    async def test_the_key_of_a_registration_is_neither_logged_nor_echoed(
        self, client: AsyncClient, caplog: pytest.LogCaptureFixture
    ) -> None:
        with caplog.at_level(logging.DEBUG):
            accepted = await client.post("/users", json=valid_register_payload())
            conflict = await client.post("/users", json=valid_register_payload())

        assert accepted.status_code == HTTPStatus.CREATED
        assert conflict.status_code == HTTPStatus.CONFLICT
        assert DEFAULT_AUTHENTICATION_KEY[:8] not in caplog.text
        assert DEFAULT_AUTHENTICATION_KEY[-8:] not in caplog.text
        assert DEFAULT_AUTHENTICATION_KEY[:8] not in accepted.text
        assert DEFAULT_AUTHENTICATION_KEY[-8:] not in accepted.text
        assert DEFAULT_AUTHENTICATION_KEY[:8] not in conflict.text
        assert DEFAULT_AUTHENTICATION_KEY[-8:] not in conflict.text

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
            assert key[:8] not in caplog.text
            assert key[-8:] not in caplog.text
            for response in (accepted, wrong_key, unknown_user):
                assert key[:8] not in response.text
                assert key[-8:] not in response.text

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
            assert key[:8] not in caplog.text
            assert key[-8:] not in caplog.text
            for response in (wrong_key, accepted):
                assert key[:8] not in response.text
                assert key[-8:] not in response.text
