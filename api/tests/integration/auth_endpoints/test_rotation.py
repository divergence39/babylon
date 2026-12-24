import base64
import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from http import HTTPStatus
from typing import Any
from uuid import UUID

import pytest
from httpx import AsyncClient
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from babylon.auth.domain.entities import User
from babylon.auth.domain.value_objects import UserId
from babylon.auth.infrastructure.database.models import UserModel
from babylon.auth.infrastructure.database.repositories import (
    SqlAlchemySessionRepository,
    SqlAlchemyUserRepository,
)
from babylon.auth.infrastructure.database.uow import SqlAlchemyUnitOfWork
from babylon.shared.infrastructure.database.exceptions import DatabaseUnavailableError
from tests.fake_clock import FakeClock
from tests.integration.factories import (
    DEFAULT_AUTHENTICATION_KEY,
    EXISTING_USER_LOOKUP_VALUE,
    NEW_AUTHENTICATION_KEY,
    NEW_SALT,
    OTHER_USER_ID,
    compute_test_username_index,
)
from tests.integration.persistence import (
    hash_of,
    read_stored_token_hashes,
    read_stored_verifier,
    store_session_with_token,
)

from .api_requests import (
    NON_CANONICAL_AUTHENTICATION_KEY,
    OTHER_AUTHENTICATION_KEY,
    OVERSIZED_AUTHENTICATION_KEY,
    OVERSIZED_SALT,
    post_login,
    post_login_options,
    put_rotation,
    valid_rotate_payload,
)
from .conftest import AuthenticatedUser, CreateRegisteredUser

# Sent by a second user, stored next to the existing one.
OTHER_USER_LOOKUP_VALUE = "d" * 42 + "A="


async def _commit_competing_write(
    session_factory: async_sessionmaker[AsyncSession], user_id: UUID
) -> None:
    """Bump the user version from another session, as a concurrent request would."""
    async with session_factory() as competing_session:
        await competing_session.execute(
            update(UserModel)
            .where(UserModel.id == user_id)
            .values(version=UserModel.version + 1)
        )
        await competing_session.commit()


class TestRotateCredentials:
    async def test_a_rotation_replaces_the_credentials_and_the_login_options(
        self, client: AsyncClient, authenticated_user: AuthenticatedUser
    ) -> None:
        payload = valid_rotate_payload()

        response = await put_rotation(client, authenticated_user.headers, **payload)

        assert response.status_code == HTTPStatus.NO_CONTENT
        old_login = await post_login(
            client, EXISTING_USER_LOOKUP_VALUE, payload["current_authentication_key"]
        )
        new_login = await post_login(
            client, EXISTING_USER_LOOKUP_VALUE, payload["new_authentication_key"]
        )
        assert old_login.status_code == HTTPStatus.UNAUTHORIZED
        assert new_login.status_code == HTTPStatus.OK
        assert "session_token" in new_login.json()
        options = await post_login_options(client, EXISTING_USER_LOOKUP_VALUE)
        assert options.json() == {
            "salt": payload["new_salt"],
            "kdf_memory_kb": payload["new_kdf_memory_kb"],
            "kdf_iterations": payload["new_kdf_iterations"],
            "kdf_parallelism": payload["new_kdf_parallelism"],
        }

    async def test_the_session_that_rotated_is_revoked(
        self, client: AsyncClient, authenticated_user: AuthenticatedUser
    ) -> None:
        rotation = await put_rotation(client, authenticated_user.headers)
        assert rotation.status_code == HTTPStatus.NO_CONTENT

        response = await put_rotation(
            client,
            authenticated_user.headers,
            current_authentication_key=NEW_AUTHENTICATION_KEY,
        )

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert response.json()["code"] == "INVALID_SESSION"

    async def test_a_rotation_revokes_every_session_of_the_user_and_only_theirs(
        self,
        client: AsyncClient,
        uow: SqlAlchemyUnitOfWork,
        db_session: AsyncSession,
        authenticated_user: AuthenticatedUser,
        create_registered_user: CreateRegisteredUser,
    ) -> None:
        other_user = await create_registered_user(
            user_id=OTHER_USER_ID,
            username_index=compute_test_username_index(OTHER_USER_LOOKUP_VALUE),
        )
        now = datetime.now(UTC)
        _, other_session = await store_session_with_token(
            uow, other_user, issued_at=now
        )
        for _ in range(2):
            await store_session_with_token(uow, authenticated_user.user, issued_at=now)

        response = await put_rotation(client, authenticated_user.headers)

        assert response.status_code == HTTPStatus.NO_CONTENT
        assert await read_stored_token_hashes(db_session) == {
            other_session.token_hash.value
        }

    async def test_a_rotation_does_not_change_the_credentials_of_another_user(
        self,
        client: AsyncClient,
        authenticated_user: AuthenticatedUser,
        create_registered_user: CreateRegisteredUser,
    ) -> None:
        await create_registered_user(
            user_id=OTHER_USER_ID,
            username_index=compute_test_username_index(OTHER_USER_LOOKUP_VALUE),
        )

        response = await put_rotation(client, authenticated_user.headers)

        assert response.status_code == HTTPStatus.NO_CONTENT
        other_login = await post_login(
            client, OTHER_USER_LOOKUP_VALUE, DEFAULT_AUTHENTICATION_KEY
        )
        assert other_login.status_code == HTTPStatus.OK

    async def test_a_rotation_to_the_maximum_kdf_parameters_is_accepted(
        self, client: AsyncClient, authenticated_user: AuthenticatedUser
    ) -> None:
        response = await put_rotation(
            client,
            authenticated_user.headers,
            new_kdf_memory_kb=1_048_576,
            new_kdf_iterations=10,
            new_kdf_parallelism=16,
        )

        assert response.status_code == HTTPStatus.NO_CONTENT

    async def test_a_wrong_current_key_is_rejected(
        self, client: AsyncClient, authenticated_user: AuthenticatedUser
    ) -> None:
        response = await put_rotation(
            client,
            authenticated_user.headers,
            current_authentication_key=OTHER_AUTHENTICATION_KEY,
        )

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert response.json()["code"] == "INVALID_CREDENTIALS"
        assert response.headers["WWW-Authenticate"] == "Bearer"

    async def test_a_wrong_current_key_revokes_no_session(
        self,
        client: AsyncClient,
        uow: SqlAlchemyUnitOfWork,
        db_session: AsyncSession,
        authenticated_user: AuthenticatedUser,
    ) -> None:
        _, other_session = await store_session_with_token(
            uow, authenticated_user.user, issued_at=datetime.now(UTC)
        )

        response = await put_rotation(
            client,
            authenticated_user.headers,
            current_authentication_key=OTHER_AUTHENTICATION_KEY,
        )

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert await read_stored_token_hashes(db_session) == {
            hash_of(authenticated_user.token),
            other_session.token_hash.value,
        }
        retry = await put_rotation(client, authenticated_user.headers)
        assert retry.status_code == HTTPStatus.NO_CONTENT

    async def test_a_failed_revocation_keeps_the_old_credentials_and_every_session(
        self,
        client: AsyncClient,
        db_session: AsyncSession,
        authenticated_user: AuthenticatedUser,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        async def fail_to_revoke(
            _repository: SqlAlchemySessionRepository, _user_id: UserId
        ) -> None:
            raise DatabaseUnavailableError()

        monkeypatch.setattr(
            SqlAlchemySessionRepository, "delete_all_of_user", fail_to_revoke
        )

        response = await put_rotation(client, authenticated_user.headers)

        assert response.status_code == HTTPStatus.SERVICE_UNAVAILABLE
        assert await read_stored_token_hashes(db_session) == {
            hash_of(authenticated_user.token)
        }
        old_login = await post_login(
            client, EXISTING_USER_LOOKUP_VALUE, DEFAULT_AUTHENTICATION_KEY
        )
        new_login = await post_login(
            client, EXISTING_USER_LOOKUP_VALUE, NEW_AUTHENTICATION_KEY
        )
        assert old_login.status_code == HTTPStatus.OK
        assert new_login.status_code == HTTPStatus.UNAUTHORIZED

    async def test_a_verifier_read_from_the_database_cannot_rotate_credentials(
        self,
        client: AsyncClient,
        db_session: AsyncSession,
        authenticated_user: AuthenticatedUser,
    ) -> None:
        """Issue #32: a database dump must not allow taking over an account."""
        stored_verifier = await read_stored_verifier(
            db_session, EXISTING_USER_LOOKUP_VALUE
        )

        response = await put_rotation(
            client,
            authenticated_user.headers,
            current_authentication_key=stored_verifier,
        )

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert response.json()["code"] == "INVALID_CREDENTIALS"

    async def test_a_rotation_recording_a_use_revokes_every_session(
        self,
        client: AsyncClient,
        db_session: AsyncSession,
        clock: FakeClock,
        authenticated_user: AuthenticatedUser,
    ) -> None:
        # Past the recording interval, so the request records a use before it
        # rotates, in the same unit of work.
        clock.advance(timedelta(minutes=2))

        response = await put_rotation(client, authenticated_user.headers)

        assert response.status_code == HTTPStatus.NO_CONTENT
        assert await read_stored_token_hashes(db_session) == set()

    @pytest.mark.parametrize(
        "build_headers",
        [
            pytest.param(lambda _token: {}, id="no-header"),
            pytest.param(
                lambda token: {"Authorization": f"Basic {token}"}, id="basic-scheme"
            ),
        ],
    )
    async def test_a_rejected_request_does_not_rotate_the_credentials(
        self,
        client: AsyncClient,
        authenticated_user: AuthenticatedUser,
        build_headers: Callable[[str], dict[str, str]],
    ) -> None:
        response = await put_rotation(client, build_headers(authenticated_user.token))

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        login = await post_login(
            client, EXISTING_USER_LOOKUP_VALUE, DEFAULT_AUTHENTICATION_KEY
        )
        assert login.status_code == HTTPStatus.OK

    @pytest.mark.parametrize(
        "invalid_request_data",
        [
            pytest.param({}, id="empty-body"),
            pytest.param(
                valid_rotate_payload(current_authentication_key=""),
                id="current-key-empty",
            ),
            pytest.param(
                valid_rotate_payload(new_authentication_key=""), id="new-key-empty"
            ),
            pytest.param(
                valid_rotate_payload(
                    new_authentication_key=NON_CANONICAL_AUTHENTICATION_KEY
                ),
                id="new-key-non-canonical",
            ),
            pytest.param(valid_rotate_payload(new_salt=""), id="salt-empty"),
            pytest.param(
                valid_rotate_payload(new_salt=OVERSIZED_SALT), id="salt-oversized"
            ),
            pytest.param(
                valid_rotate_payload(new_salt=NEW_SALT[:-1]), id="salt-missing-padding"
            ),
            pytest.param(
                valid_rotate_payload(new_salt=NEW_SALT + "A"),
                id="salt-extra-character",
            ),
            pytest.param(
                valid_rotate_payload(new_salt=base64.b64encode(b"b" * 31).decode()),
                id="salt-31-bytes",
            ),
            pytest.param(
                valid_rotate_payload(new_salt=base64.b64encode(b"b" * 33).decode()),
                id="salt-33-bytes",
            ),
            pytest.param(
                valid_rotate_payload(new_salt=NEW_SALT[:-2] + "9="),
                id="salt-non-canonical",
            ),
            pytest.param(
                valid_rotate_payload(
                    current_authentication_key=OVERSIZED_AUTHENTICATION_KEY
                ),
                id="current-key-oversized",
            ),
            pytest.param(
                valid_rotate_payload(
                    new_authentication_key=OVERSIZED_AUTHENTICATION_KEY
                ),
                id="new-key-oversized",
            ),
            pytest.param(
                valid_rotate_payload(new_kdf_memory_kb=-1), id="memory-negative"
            ),
            pytest.param(valid_rotate_payload(new_kdf_memory_kb=0), id="memory-zero"),
            pytest.param(
                valid_rotate_payload(new_kdf_memory_kb=65_535),
                id="memory-below-minimum",
            ),
            pytest.param(
                valid_rotate_payload(new_kdf_memory_kb=1_048_577),
                id="memory-above-maximum",
            ),
            pytest.param(
                valid_rotate_payload(new_kdf_iterations=-1), id="iterations-negative"
            ),
            pytest.param(
                valid_rotate_payload(new_kdf_iterations=0), id="iterations-zero"
            ),
            pytest.param(
                valid_rotate_payload(new_kdf_iterations=2),
                id="iterations-below-minimum",
            ),
            pytest.param(
                valid_rotate_payload(new_kdf_iterations=11),
                id="iterations-above-maximum",
            ),
            pytest.param(
                valid_rotate_payload(new_kdf_parallelism=-1), id="parallelism-negative"
            ),
            pytest.param(
                valid_rotate_payload(new_kdf_parallelism=0), id="parallelism-zero"
            ),
            pytest.param(
                valid_rotate_payload(new_kdf_parallelism=17),
                id="parallelism-above-maximum",
            ),
        ],
    )
    async def test_an_invalid_request_is_a_validation_error(
        self,
        client: AsyncClient,
        authenticated_user: AuthenticatedUser,
        invalid_request_data: dict[str, Any],
    ) -> None:
        response = await client.put(
            "/users/me/credentials",
            json=invalid_request_data,
            headers=authenticated_user.headers,
        )

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert response.json()["code"] == "VALIDATION_ERROR"


class TestConcurrentModification:
    """Optimistic-locking conflicts surfaced through the HTTP API."""

    async def test_a_rotation_that_loses_a_race_is_reported_as_a_conflict(
        self,
        client: AsyncClient,
        session_factory: async_sessionmaker[AsyncSession],
        authenticated_user: AuthenticatedUser,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """Covers the defensive mapping, for a future writer that does not reserve.

        Both writers of a user reserve it before changing it, so today two of them
        cannot race this way. A competing write is injected between the use case's
        read and its update, which needs the use case to read through
        ``find_by_id_for_update`` and ``session_factory`` to share one connection
        (savepoint mode): the competing session sees the user created by the
        fixture, and its write is not blocked by a reservation held on that same
        connection.
        """
        existing_user = authenticated_user.user
        original_find_by_id = SqlAlchemyUserRepository.find_by_id_for_update

        async def find_then_lose_the_race(
            repository: SqlAlchemyUserRepository, user_id: UserId
        ) -> User | None:
            user = await original_find_by_id(repository, user_id)
            await _commit_competing_write(session_factory, user_id.value)
            return user

        monkeypatch.setattr(
            SqlAlchemyUserRepository, "find_by_id_for_update", find_then_lose_the_race
        )

        with caplog.at_level(logging.DEBUG):
            response = await put_rotation(client, authenticated_user.headers)

        assert response.status_code == HTTPStatus.CONFLICT
        assert response.json()["code"] == "USER_CONCURRENT_MODIFICATION"
        assert str(existing_user.id.value) not in response.text
        for key in (DEFAULT_AUTHENTICATION_KEY, NEW_AUTHENTICATION_KEY):
            assert key[:8] not in caplog.text
            assert key[-8:] not in caplog.text
