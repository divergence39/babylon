import base64
from http import HTTPStatus
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from babylon.auth.infrastructure.database.models import UserModel
from tests.integration.factories import NEW_SALT, derive_test_verifier
from tests.integration.persistence import read_stored_verifier

from .api_requests import (
    NON_CANONICAL_AUTHENTICATION_KEY,
    OTHER_AUTHENTICATION_KEY,
    OVERSIZED_AUTHENTICATION_KEY,
    OVERSIZED_SALT,
    VALID_SALT,
    post_login,
    post_login_options,
    valid_register_payload,
)


class TestRegisterUser:
    async def test_a_registered_user_can_log_in_and_gets_back_the_options_they_sent(
        self, client: AsyncClient
    ) -> None:
        payload = valid_register_payload()

        response = await client.post("/users", json=payload)

        assert response.status_code == HTTPStatus.CREATED
        login = await post_login(
            client, payload["username_hash"], payload["authentication_key"]
        )
        assert login.status_code == HTTPStatus.OK
        assert "session_token" in login.json()
        options = await post_login_options(client, payload["username_hash"])
        assert options.json() == {
            "salt": payload["salt"],
            "kdf_memory_kb": payload["kdf_memory_kb"],
            "kdf_iterations": payload["kdf_iterations"],
            "kdf_parallelism": payload["kdf_parallelism"],
        }

    async def test_a_registration_returns_the_id_of_the_stored_user(
        self, client: AsyncClient, db_session: AsyncSession
    ) -> None:
        response = await client.post("/users", json=valid_register_payload())

        assert response.status_code == HTTPStatus.CREATED
        stored_id = (await db_session.scalars(select(UserModel.id))).one()
        assert response.json() == {"user_id": str(stored_id)}

    async def test_a_registration_with_the_maximum_kdf_parameters_is_accepted(
        self, client: AsyncClient
    ) -> None:
        payload = valid_register_payload(
            kdf_memory_kb=1_048_576, kdf_iterations=10, kdf_parallelism=16
        )

        response = await client.post("/users", json=payload)

        assert response.status_code == HTTPStatus.CREATED

    async def test_a_taken_username_cannot_be_registered_again_with_other_credentials(
        self, client: AsyncClient
    ) -> None:
        """Otherwise anyone could take over an account by registering its username."""
        first_payload = valid_register_payload()
        second_payload = valid_register_payload(
            authentication_key=OTHER_AUTHENTICATION_KEY, salt=NEW_SALT
        )

        first = await client.post("/users", json=first_payload)
        second = await client.post("/users", json=second_payload)

        assert first.status_code == HTTPStatus.CREATED
        assert second.status_code == HTTPStatus.CONFLICT
        assert second.json()["code"] == "USER_ALREADY_EXISTS"
        owner_login = await post_login(
            client, first_payload["username_hash"], first_payload["authentication_key"]
        )
        assert owner_login.status_code == HTTPStatus.OK
        options = await post_login_options(client, first_payload["username_hash"])
        assert options.json()["salt"] == first_payload["salt"]

    async def test_the_stored_value_is_the_peppered_verifier_and_not_the_key(
        self,
        client: AsyncClient,
        db_session: AsyncSession,
    ) -> None:
        payload = valid_register_payload()

        response = await client.post("/users", json=payload)

        assert response.status_code == HTTPStatus.CREATED
        stored_verifier = await read_stored_verifier(
            db_session, payload["username_hash"]
        )
        assert stored_verifier != payload["authentication_key"]
        expected = derive_test_verifier(payload["authentication_key"])
        assert stored_verifier == expected.value

    @pytest.mark.parametrize(
        "invalid_request_data",
        [
            pytest.param({}, id="empty-body"),
            pytest.param(
                valid_register_payload(username_hash=""), id="username-hash-empty"
            ),
            pytest.param(valid_register_payload(authentication_key=""), id="key-empty"),
            pytest.param(
                valid_register_payload(
                    authentication_key=NON_CANONICAL_AUTHENTICATION_KEY
                ),
                id="key-non-canonical",
            ),
            pytest.param(valid_register_payload(salt=""), id="salt-empty"),
            pytest.param(
                valid_register_payload(salt=OVERSIZED_SALT), id="salt-oversized"
            ),
            pytest.param(
                valid_register_payload(salt=VALID_SALT[:-1]), id="salt-missing-padding"
            ),
            pytest.param(
                valid_register_payload(salt=VALID_SALT + "A"),
                id="salt-extra-character",
            ),
            pytest.param(
                valid_register_payload(salt=base64.b64encode(b"a" * 31).decode()),
                id="salt-31-bytes",
            ),
            pytest.param(
                valid_register_payload(salt=base64.b64encode(b"a" * 33).decode()),
                id="salt-33-bytes",
            ),
            pytest.param(
                valid_register_payload(salt=VALID_SALT[:-2] + "9="),
                id="salt-non-canonical",
            ),
            pytest.param(
                valid_register_payload(authentication_key=OVERSIZED_AUTHENTICATION_KEY),
                id="key-oversized",
            ),
            pytest.param(
                valid_register_payload(kdf_memory_kb=-1), id="memory-negative"
            ),
            pytest.param(valid_register_payload(kdf_memory_kb=0), id="memory-zero"),
            pytest.param(
                valid_register_payload(kdf_memory_kb=65_535), id="memory-below-minimum"
            ),
            pytest.param(
                valid_register_payload(kdf_memory_kb=1_048_577),
                id="memory-above-maximum",
            ),
            pytest.param(
                valid_register_payload(kdf_iterations=-1), id="iterations-negative"
            ),
            pytest.param(
                valid_register_payload(kdf_iterations=0), id="iterations-zero"
            ),
            pytest.param(
                valid_register_payload(kdf_iterations=2), id="iterations-below-minimum"
            ),
            pytest.param(
                valid_register_payload(kdf_iterations=11),
                id="iterations-above-maximum",
            ),
            pytest.param(
                valid_register_payload(kdf_parallelism=-1), id="parallelism-negative"
            ),
            pytest.param(
                valid_register_payload(kdf_parallelism=0), id="parallelism-zero"
            ),
            pytest.param(
                valid_register_payload(kdf_parallelism=17),
                id="parallelism-above-maximum",
            ),
        ],
    )
    async def test_an_invalid_request_is_a_validation_error(
        self, client: AsyncClient, invalid_request_data: dict[str, Any]
    ) -> None:
        response = await client.post("/users", json=invalid_request_data)

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert response.json()["code"] == "VALIDATION_ERROR"
