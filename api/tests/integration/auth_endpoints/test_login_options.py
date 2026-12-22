import base64
from http import HTTPStatus
from typing import Any

import pytest
from httpx import AsyncClient

from tests.integration.factories import EXISTING_USER_LOOKUP_VALUE

from .api_requests import UNKNOWN_USERNAME_HASH, post_login_options
from .conftest import CreateRegisteredUser

OTHER_UNKNOWN_USERNAME_HASH = "b" * 42 + "A="


class TestGetLoginOptions:
    async def test_a_registered_user_gets_their_stored_options(
        self,
        client: AsyncClient,
        create_registered_user: CreateRegisteredUser,
    ) -> None:
        existing_user = await create_registered_user()

        response = await post_login_options(client, EXISTING_USER_LOOKUP_VALUE)

        assert response.status_code == HTTPStatus.OK
        assert response.json() == {
            "salt": existing_user.salt.value,
            "kdf_memory_kb": existing_user.kdf_configuration.memory_kb,
            "kdf_iterations": existing_user.kdf_configuration.iterations,
            "kdf_parallelism": existing_user.kdf_configuration.parallelism,
        }

    async def test_an_unknown_user_looks_like_a_user_with_the_default_kdf_parameters(
        self,
        client: AsyncClient,
        create_registered_user: CreateRegisteredUser,
    ) -> None:
        """A visible difference would tell an attacker which usernames exist."""
        await create_registered_user()

        real = await post_login_options(client, EXISTING_USER_LOOKUP_VALUE)
        decoy = await post_login_options(client, UNKNOWN_USERNAME_HASH)

        assert real.status_code == decoy.status_code == HTTPStatus.OK
        assert real.headers == decoy.headers
        real_body, decoy_body = real.json(), decoy.json()
        assert real_body.keys() == decoy_body.keys()
        assert len(real_body["salt"]) == len(decoy_body["salt"])
        for body in (real_body, decoy_body):
            assert len(base64.b64decode(body["salt"], validate=True)) == 32
        kdf_fields = ("kdf_memory_kb", "kdf_iterations", "kdf_parallelism")
        assert [real_body[field] for field in kdf_fields] == [
            decoy_body[field] for field in kdf_fields
        ]

    async def test_an_unknown_user_gets_the_same_salt_on_every_request(
        self, client: AsyncClient
    ) -> None:
        first = await post_login_options(client, UNKNOWN_USERNAME_HASH)
        second = await post_login_options(client, UNKNOWN_USERNAME_HASH)

        assert first.json()["salt"] == second.json()["salt"]

    async def test_different_unknown_users_get_different_salts(
        self, client: AsyncClient
    ) -> None:
        first = await post_login_options(client, UNKNOWN_USERNAME_HASH)
        second = await post_login_options(client, OTHER_UNKNOWN_USERNAME_HASH)

        assert first.json()["salt"] != second.json()["salt"]

    @pytest.mark.parametrize(
        "invalid_request_data",
        [
            pytest.param({}, id="empty-body"),
            pytest.param({"username_hash": ""}, id="username-hash-empty"),
            pytest.param({"username_hash": 12345}, id="username-hash-not-a-string"),
        ],
    )
    async def test_an_invalid_request_is_a_validation_error(
        self, client: AsyncClient, invalid_request_data: dict[str, Any]
    ) -> None:
        response = await client.post("/auth/login-options", json=invalid_request_data)

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert response.json()["code"] == "VALIDATION_ERROR"
