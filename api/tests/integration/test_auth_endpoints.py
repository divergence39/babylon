import base64
import logging
from collections.abc import AsyncGenerator, Awaitable, Callable
from http import HTTPStatus
from typing import Any, cast
from uuid import UUID, uuid7

import pytest
from httpx import ASGITransport, AsyncClient, Response
from sqlalchemy import select, update
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from babylon.auth.domain.entities import User
from babylon.auth.domain.value_objects import (
    AuthenticationKey,
    UserId,
    UsernameHash,
    UsernameIndex,
)
from babylon.auth.infrastructure.crypto.hmac_authentication_verifier_deriver import (
    HmacAuthenticationVerifierDeriver,
)
from babylon.auth.infrastructure.crypto.hmac_fallback_salt_generator import (
    HmacFallbackSaltGenerator,
)
from babylon.auth.infrastructure.crypto.hmac_username_indexer import (
    HmacUsernameIndexer,
)
from babylon.auth.infrastructure.database.models import UserModel
from babylon.auth.infrastructure.database.repositories import SqlAlchemyUserRepository
from babylon.auth.infrastructure.database.uow import SqlAlchemyUnitOfWork
from babylon.auth.presentation.dependencies import (
    get_authentication_verifier_deriver,
    get_fallback_salt_generator,
    get_uow,
    get_username_indexer,
)
from babylon.auth.presentation.schemas import (
    LoginOptionsRequest,
    LoginOptionsResponse,
    LoginRequest,
    LoginResponse,
    RegisterUserRequest,
    RotateCredentialsRequest,
)
from babylon.main import app

from .factories import (
    DEFAULT_AUTHENTICATION_KEY,
    TEST_AUTH_PEPPER,
    UserFactory,
    sensitive_values,
)

# Lookup value the client sends for the user built by create_registered_user.
EXISTING_USER_LOOKUP_VALUE = "ziciPa56GT7tKXHt5xua255MCsQAAjsFQEQFfWcZyUU="
UNKNOWN_USERNAME_HASH = "a" * 42 + "A="
OTHER_UNKNOWN_USERNAME_HASH = "b" * 42 + "A="
TEST_FALLBACK_SALT_KEY = b"k" * 32
NEW_AUTHENTICATION_KEY = base64.b64encode(b"N" * 32).decode()
OTHER_AUTHENTICATION_KEY = base64.b64encode(b"O" * 32).decode()
# The same 32 bytes as DEFAULT_AUTHENTICATION_KEY, with the unused bits of the
# last Base64 character set: well-formed but not canonical.
NON_CANONICAL_AUTHENTICATION_KEY = DEFAULT_AUTHENTICATION_KEY[:-2] + "t="
TEST_USERNAME_PEPPER = b"u" * 32
# Well-formed apart from their size: only a length limit can reject them.
VALID_SALT = base64.b64encode(b"a" * 32).decode()
NEW_SALT = base64.b64encode(b"b" * 32).decode()
OVERSIZED_SALT = "a" * 10_000
OVERSIZED_AUTHENTICATION_KEY = "A" * 10_000


def _override_dependencies(
    unit_of_work_factory: Callable[[], SqlAlchemyUnitOfWork],
) -> None:
    """Replace the dependencies that need the lifespan, which ASGITransport skips."""
    app.dependency_overrides[get_uow] = unit_of_work_factory
    app.dependency_overrides[get_fallback_salt_generator] = lambda: (
        HmacFallbackSaltGenerator(key=TEST_FALLBACK_SALT_KEY)
    )
    app.dependency_overrides[get_authentication_verifier_deriver] = lambda: (
        HmacAuthenticationVerifierDeriver(pepper=TEST_AUTH_PEPPER)
    )
    app.dependency_overrides[get_username_indexer] = lambda: HmacUsernameIndexer(
        pepper=TEST_USERNAME_PEPPER
    )


def _username_index_of(lookup_value: str) -> UsernameIndex:
    """Compute the index the API stores for a lookup value."""
    indexer = HmacUsernameIndexer(pepper=TEST_USERNAME_PEPPER)
    return indexer.compute_index(UsernameHash(lookup_value))


@pytest.fixture
async def client(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncGenerator[AsyncClient]:
    """Provide a function-scoped FastAPI TestClient for the test application."""

    def override_get_uow() -> SqlAlchemyUnitOfWork:
        """Dependency injection for the SqlAlchemyUnitOfWork."""
        return SqlAlchemyUnitOfWork(session_factory=session_factory)

    _override_dependencies(override_get_uow)

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as test_client:
        yield test_client

    app.dependency_overrides.clear()


@pytest.fixture
async def non_raising_client(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncGenerator[AsyncClient]:
    """Provide a client that returns the 500 response instead of re-raising.

    Starlette re-raises unhandled exceptions after sending the 500 response, which
    the default ASGITransport would propagate into the test.
    """

    def override_get_uow() -> SqlAlchemyUnitOfWork:
        return SqlAlchemyUnitOfWork(session_factory=session_factory)

    _override_dependencies(override_get_uow)

    async with AsyncClient(
        transport=ASGITransport(app=app, raise_app_exceptions=False),
        base_url="http://testserver",
    ) as test_client:
        yield test_client

    app.dependency_overrides.clear()


class _UnreachableDatabaseSession:
    """Session stand-in whose every database round-trip fails like a lost link."""

    def add(self, _instance: object) -> None:
        """Accept the instance: adding to a session never touches the network."""

    async def get(self, *_args: Any, **_kwargs: Any) -> None:
        raise _connection_lost()

    async def execute(self, *_args: Any, **_kwargs: Any) -> None:
        raise _connection_lost()

    async def flush(self) -> None:
        raise _connection_lost()

    async def commit(self) -> None:
        raise _connection_lost()

    async def rollback(self) -> None:
        raise _connection_lost()

    async def close(self) -> None:
        """Closing a session that never connected is a no-op."""

    def __getattr__(self, name: str) -> Any:
        # Fail loudly if the repository starts using a session method this
        # stand-in does not simulate, instead of surfacing a misleading 500.
        message = f"_UnreachableDatabaseSession does not simulate session.{name}"
        raise AssertionError(message)


def _connection_lost() -> OperationalError:
    return OperationalError("SELECT 1", {}, Exception("connection lost"))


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


@pytest.fixture
async def unreachable_database_client() -> AsyncGenerator[AsyncClient]:
    """Provide a client whose unit of work cannot reach the database."""

    def override_get_uow() -> SqlAlchemyUnitOfWork:
        return SqlAlchemyUnitOfWork(
            session_factory=lambda: cast(AsyncSession, _UnreachableDatabaseSession())
        )

    _override_dependencies(override_get_uow)

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as test_client:
        yield test_client

    app.dependency_overrides.clear()


@pytest.fixture
def create_registered_user(
    uow: SqlAlchemyUnitOfWork,
    user_factory: type[UserFactory],
) -> Callable[..., Awaitable[User]]:
    """Provide an async factory to persist customized Users in the test DB.

    Unless overridden, the user is stored under the index of
    EXISTING_USER_LOOKUP_VALUE, as if it had registered through the API.
    """

    async def _create(**overrides: Any) -> User:
        overrides.setdefault(
            "username_index", _username_index_of(EXISTING_USER_LOOKUP_VALUE)
        )
        user = user_factory.build(**overrides)
        async with uow:
            await uow.users.add(user)
            await uow.commit()
        return user

    return _create


def _valid_register_payload(**overrides: Any) -> dict[str, Any]:
    """Provide a valid payload for registering a user."""
    return {
        "username_hash": "a" * 42 + "A=",
        "authentication_key": DEFAULT_AUTHENTICATION_KEY,
        "salt": VALID_SALT,
        "kdf_memory_kb": 65536,
        "kdf_iterations": 10,
        "kdf_parallelism": 8,
        **overrides,
    }


def _valid_rotate_payload(**overrides: Any) -> dict[str, Any]:
    """Provide a valid payload for rotating user credentials."""
    return {
        "user_id": str(uuid7()),
        "current_authentication_key": DEFAULT_AUTHENTICATION_KEY,
        "new_authentication_key": NEW_AUTHENTICATION_KEY,
        "new_salt": NEW_SALT,
        "new_kdf_memory_kb": 65536,
        "new_kdf_iterations": 10,
        "new_kdf_parallelism": 4,
        **overrides,
    }


async def _post_login_options(client: AsyncClient, username_hash: str) -> Response:
    return await client.post(
        "/auth/login-options",
        json=LoginOptionsRequest(username_hash=username_hash).model_dump(mode="json"),
    )


async def _post_login(
    client: AsyncClient, username_hash: str, authentication_key: str
) -> Response:
    return await client.post(
        "/auth/login",
        json=LoginRequest(
            username_hash=username_hash, authentication_key=authentication_key
        ).model_dump(mode="json"),
    )


async def _read_stored_verifier(db_session: AsyncSession, lookup_value: str) -> str:
    """Read the verifier column as a database dump would expose it."""
    result = await db_session.execute(
        select(UserModel.authentication_verifier).where(
            UserModel.username_index == _username_index_of(lookup_value).value
        )
    )
    return result.scalar_one()


class TestGetLoginOptions:
    """Integration tests for the /auth/login-options endpoint."""

    async def test_get_login_options(
        self,
        client: AsyncClient,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        """Test the /auth/login-options endpoint."""

        existing_user = await create_registered_user()

        request_data = LoginOptionsRequest(username_hash=EXISTING_USER_LOOKUP_VALUE)

        response = await client.post(
            "/auth/login-options", json=request_data.model_dump(mode="json")
        )

        assert response.status_code == HTTPStatus.OK
        body = response.json()
        assert (
            body
            == LoginOptionsResponse(
                salt=existing_user.salt.value,
                kdf_memory_kb=existing_user.kdf_configuration.memory_kb,
                kdf_iterations=existing_user.kdf_configuration.iterations,
                kdf_parallelism=existing_user.kdf_configuration.parallelism,
            ).model_dump()
        )

    async def test_unknown_user_options_are_indistinguishable_from_real_ones(
        self,
        client: AsyncClient,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        """An observer must not be able to tell real and decoy responses apart."""
        await create_registered_user()

        real = await _post_login_options(client, EXISTING_USER_LOOKUP_VALUE)
        decoy = await _post_login_options(client, UNKNOWN_USERNAME_HASH)

        assert real.status_code == decoy.status_code == HTTPStatus.OK
        real_body, decoy_body = real.json(), decoy.json()
        assert real_body.keys() == decoy_body.keys()
        assert len(real_body["salt"]) == len(decoy_body["salt"])
        for body in (real_body, decoy_body):
            assert len(base64.b64decode(body["salt"], validate=True)) == 32
        kdf_fields = ("kdf_memory_kb", "kdf_iterations", "kdf_parallelism")
        assert [real_body[field] for field in kdf_fields] == [
            decoy_body[field] for field in kdf_fields
        ]

    async def test_unknown_user_gets_the_same_salt_on_every_request(
        self, client: AsyncClient
    ) -> None:
        first = await _post_login_options(client, UNKNOWN_USERNAME_HASH)
        second = await _post_login_options(client, UNKNOWN_USERNAME_HASH)

        assert first.json()["salt"] == second.json()["salt"]

    async def test_different_unknown_users_get_different_salts(
        self, client: AsyncClient
    ) -> None:
        first = await _post_login_options(client, UNKNOWN_USERNAME_HASH)
        second = await _post_login_options(client, OTHER_UNKNOWN_USERNAME_HASH)

        assert first.json()["salt"] != second.json()["salt"]

    @pytest.mark.parametrize(
        "invalid_request_data",
        [
            {},  # Missing required field 'username_hash'
            {"username_hash": ""},  # Empty string for 'username_hash'
            {"username_hash": 12345},  # Invalid type for 'username_hash'
        ],
    )
    async def test_get_login_options_with_invalid_request(
        self, client: AsyncClient, invalid_request_data: dict[str, Any]
    ) -> None:
        """Test the /auth/login-options endpoint with an invalid request."""

        response = await client.post("/auth/login-options", json=invalid_request_data)

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert response.json()["code"] == "VALIDATION_ERROR"

    async def test_get_login_options_with_broken_data(
        self, client: AsyncClient
    ) -> None:
        """Test the auth/login-options endpoint with broken data."""

        response = await client.post(
            "/auth/login-options",
            content="{bad-json",
            headers={"Content-Type": "application/json"},
        )

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert response.json()["code"] == "VALIDATION_ERROR"


class TestLogin:
    """Integration tests for the /auth/login endpoint."""

    async def test_login_with_valid_credentials(
        self,
        client: AsyncClient,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        """Test the /auth/login endpoint with valid credentials."""

        existing_user = await create_registered_user()

        request_data = LoginRequest(
            username_hash=EXISTING_USER_LOOKUP_VALUE,
            authentication_key=DEFAULT_AUTHENTICATION_KEY,
        )

        response = await client.post(
            "/auth/login", json=request_data.model_dump(mode="json")
        )

        assert response.status_code == HTTPStatus.OK
        assert response.json() == LoginResponse(
            user_id=existing_user.id.value,
        ).model_dump(mode="json")

    async def test_login_with_invalid_credentials(
        self,
        client: AsyncClient,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        """Test the /auth/login endpoint with invalid credentials."""

        await create_registered_user()

        request_data = LoginRequest(
            username_hash=EXISTING_USER_LOOKUP_VALUE,
            authentication_key=OTHER_AUTHENTICATION_KEY,
        )

        response = await client.post(
            "/auth/login", json=request_data.model_dump(mode="json")
        )

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert response.json()["code"] == "INVALID_CREDENTIALS"

    async def test_login_with_nonexistent_user(
        self,
        client: AsyncClient,
    ) -> None:
        """Test the /auth/login endpoint with a non-existent user."""

        request_data = LoginRequest(
            username_hash="a" * 42 + "A=",
            authentication_key=DEFAULT_AUTHENTICATION_KEY,
        )

        response = await client.post(
            "/auth/login", json=request_data.model_dump(mode="json")
        )

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert response.json()["code"] == "INVALID_CREDENTIALS"

    async def test_a_verifier_read_from_the_database_is_rejected(
        self,
        client: AsyncClient,
        db_session: AsyncSession,
    ) -> None:
        """Issue #32: a database dump must not be enough to log in (pass-the-hash)."""
        payload = _valid_register_payload()
        registration = await client.post("/users", json=payload)
        assert registration.status_code == HTTPStatus.CREATED
        stored_verifier = await _read_stored_verifier(
            db_session, payload["username_hash"]
        )

        response = await _post_login(client, payload["username_hash"], stored_verifier)

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert response.json()["code"] == "INVALID_CREDENTIALS"

    async def test_login_rejection_of_a_malformed_key_does_not_reveal_user_existence(
        self,
        client: AsyncClient,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        """Rejected input must fail the same way for any username."""
        await create_registered_user()

        for_existing_user = await client.post(
            "/auth/login",
            json={
                "username_hash": EXISTING_USER_LOOKUP_VALUE,
                "authentication_key": NON_CANONICAL_AUTHENTICATION_KEY,
            },
        )
        for_unknown_user = await client.post(
            "/auth/login",
            json={
                "username_hash": UNKNOWN_USERNAME_HASH,
                "authentication_key": NON_CANONICAL_AUTHENTICATION_KEY,
            },
        )

        assert for_existing_user.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert for_existing_user.status_code == for_unknown_user.status_code
        assert for_existing_user.json() == for_unknown_user.json()

    @pytest.mark.parametrize(
        "invalid_request_data",
        [
            {},
            {
                "username_hash": "",
                "authentication_key": DEFAULT_AUTHENTICATION_KEY,
            },
            {"username_hash": "a" * 42 + "A=", "authentication_key": ""},
            {
                "username_hash": "a" * 42 + "A=",
                "authentication_key": OVERSIZED_AUTHENTICATION_KEY,
            },
            {
                "username_hash": "a" * 42 + "A=",
                "authentication_key": NON_CANONICAL_AUTHENTICATION_KEY,
            },
        ],
    )
    async def test_login_with_invalid_request(
        self, client: AsyncClient, invalid_request_data: dict[str, Any]
    ) -> None:

        response = await client.post("/auth/login", json=invalid_request_data)

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert response.json()["code"] == "VALIDATION_ERROR"

    async def test_login_with_broken_request(self, client: AsyncClient) -> None:
        """Test the /auth/login endpoint with broken request data."""

        response = await client.post(
            "/auth/login",
            content="{bad-json",
            headers={"Content-Type": "application/json"},
        )

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert response.json()["code"] == "VALIDATION_ERROR"


class TestRegisterUser:
    """Integration tests for the /users endpoint."""

    async def test_register_user_with_valid_data(
        self,
        client: AsyncClient,
    ) -> None:
        """Test the /users endpoint with valid data."""

        request_data = RegisterUserRequest(**_valid_register_payload())

        response = await client.post(
            "/users", json=request_data.model_dump(mode="json")
        )

        assert response.status_code == HTTPStatus.CREATED
        body = response.json()
        assert "user_id" in body
        assert isinstance(body["user_id"], str)
        assert len(body["user_id"]) > 0
        login = await _post_login(
            client, request_data.username_hash, request_data.authentication_key
        )
        assert login.status_code == HTTPStatus.OK
        assert login.json()["user_id"] == body["user_id"]
        options = await _post_login_options(client, request_data.username_hash)
        assert options.json() == LoginOptionsResponse(
            salt=request_data.salt,
            kdf_memory_kb=request_data.kdf_memory_kb,
            kdf_iterations=request_data.kdf_iterations,
            kdf_parallelism=request_data.kdf_parallelism,
        ).model_dump(mode="json")

    async def test_register_user_accepts_the_maximum_kdf_parameters(
        self, client: AsyncClient
    ) -> None:
        payload = _valid_register_payload(
            kdf_memory_kb=1_048_576, kdf_iterations=10, kdf_parallelism=16
        )

        response = await client.post("/users", json=payload)

        assert response.status_code == HTTPStatus.CREATED

    async def test_stored_value_is_the_peppered_verifier_and_not_the_key(
        self,
        client: AsyncClient,
        db_session: AsyncSession,
    ) -> None:
        payload = _valid_register_payload()

        response = await client.post("/users", json=payload)

        assert response.status_code == HTTPStatus.CREATED
        stored_verifier = await _read_stored_verifier(
            db_session, payload["username_hash"]
        )
        assert stored_verifier != payload["authentication_key"]
        expected = HmacAuthenticationVerifierDeriver(
            pepper=TEST_AUTH_PEPPER
        ).derive_verifier(AuthenticationKey(payload["authentication_key"]))
        assert stored_verifier == expected.value

    async def test_register_user_with_existing_username(
        self,
        client: AsyncClient,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        """Test the /users endpoint with an existing username."""

        await create_registered_user()

        request_data = RegisterUserRequest(
            **_valid_register_payload(username_hash=EXISTING_USER_LOOKUP_VALUE)
        )

        response = await client.post(
            "/users", json=request_data.model_dump(mode="json")
        )

        assert response.status_code == HTTPStatus.CONFLICT
        assert response.json()["code"] == "USER_ALREADY_EXISTS"

    @pytest.mark.parametrize(
        "invalid_request_data",
        [
            {},  # Missing all required fields
            _valid_register_payload(username_hash=""),
            _valid_register_payload(authentication_key=""),
            _valid_register_payload(
                authentication_key=NON_CANONICAL_AUTHENTICATION_KEY
            ),
            _valid_register_payload(salt=""),
            _valid_register_payload(salt=OVERSIZED_SALT),
            _valid_register_payload(salt=VALID_SALT[:-1]),  # 43 characters
            _valid_register_payload(salt=VALID_SALT + "A"),  # 45 characters
            _valid_register_payload(salt=base64.b64encode(b"a" * 31).decode()),
            _valid_register_payload(salt=base64.b64encode(b"a" * 33).decode()),
            _valid_register_payload(salt=VALID_SALT[:-2] + "9="),  # non-canonical
            _valid_register_payload(authentication_key=OVERSIZED_AUTHENTICATION_KEY),
            _valid_register_payload(kdf_memory_kb=-1),
            _valid_register_payload(kdf_memory_kb=0),
            _valid_register_payload(kdf_memory_kb=65_535),
            _valid_register_payload(kdf_memory_kb=1_048_577),
            _valid_register_payload(kdf_iterations=-1),
            _valid_register_payload(kdf_iterations=0),
            _valid_register_payload(kdf_iterations=2),
            _valid_register_payload(kdf_iterations=11),
            _valid_register_payload(kdf_parallelism=-1),
            _valid_register_payload(kdf_parallelism=0),
        ],
    )
    async def test_register_user_with_invalid_request(
        self,
        client: AsyncClient,
        invalid_request_data: dict[str, Any],
    ) -> None:
        """Test the /users endpoint with an invalid request."""

        response = await client.post("/users", json=invalid_request_data)

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert response.json()["code"] == "VALIDATION_ERROR"

    async def test_register_user_with_broken_request(self, client: AsyncClient) -> None:
        """Test the auth/register endpoint with a broken request."""

        response = await client.post(
            "/users",
            content="{bad-json",
            headers={"Content-Type": "application/json"},
        )

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert response.json()["code"] == "VALIDATION_ERROR"


class TestRotateCredentials:
    """Integration tests for the /users/me/credentials endpoint."""

    async def test_rotate_credentials_with_valid_data(
        self,
        client: AsyncClient,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        """Test the /users/me/credentials endpoint with valid data."""

        existing_user = await create_registered_user()

        request_data = RotateCredentialsRequest(
            **_valid_rotate_payload(user_id=str(existing_user.id.value))
        )

        response = await client.put(
            "/users/me/credentials", json=request_data.model_dump(mode="json")
        )

        assert response.status_code == HTTPStatus.NO_CONTENT
        old_login = await _post_login(
            client,
            EXISTING_USER_LOOKUP_VALUE,
            request_data.current_authentication_key,
        )
        new_login = await _post_login(
            client, EXISTING_USER_LOOKUP_VALUE, request_data.new_authentication_key
        )
        assert old_login.status_code == HTTPStatus.UNAUTHORIZED
        assert new_login.status_code == HTTPStatus.OK
        assert new_login.json()["user_id"] == str(existing_user.id.value)
        options = await _post_login_options(client, EXISTING_USER_LOOKUP_VALUE)
        assert options.json() == LoginOptionsResponse(
            salt=request_data.new_salt,
            kdf_memory_kb=request_data.new_kdf_memory_kb,
            kdf_iterations=request_data.new_kdf_iterations,
            kdf_parallelism=request_data.new_kdf_parallelism,
        ).model_dump(mode="json")

    async def test_rotate_credentials_accepts_the_maximum_kdf_parameters(
        self,
        client: AsyncClient,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        existing_user = await create_registered_user()
        payload = _valid_rotate_payload(
            user_id=str(existing_user.id.value),
            new_kdf_memory_kb=1_048_576,
            new_kdf_iterations=10,
            new_kdf_parallelism=16,
        )

        response = await client.put("/users/me/credentials", json=payload)

        assert response.status_code == HTTPStatus.NO_CONTENT

    async def test_rotate_credentials_with_invalid_data(
        self,
        client: AsyncClient,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        """Test the /users/me/credentials endpoint with invalid data."""

        existing_user = await create_registered_user()

        request_data = RotateCredentialsRequest(
            **_valid_rotate_payload(
                user_id=existing_user.id.value,
                current_authentication_key=OTHER_AUTHENTICATION_KEY,
            )
        )

        response = await client.put(
            "/users/me/credentials", json=request_data.model_dump(mode="json")
        )

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert response.json()["code"] == "INVALID_CREDENTIALS"

    async def test_a_verifier_read_from_the_database_cannot_rotate_credentials(
        self,
        client: AsyncClient,
        db_session: AsyncSession,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        """Issue #32: a database dump must not allow taking over an account."""
        existing_user = await create_registered_user()
        stored_verifier = await _read_stored_verifier(
            db_session, EXISTING_USER_LOOKUP_VALUE
        )

        response = await client.put(
            "/users/me/credentials",
            json=_valid_rotate_payload(
                user_id=str(existing_user.id.value),
                current_authentication_key=stored_verifier,
            ),
        )

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert response.json()["code"] == "INVALID_CREDENTIALS"

    async def test_rotate_credentials_with_nonexistent_user(
        self,
        client: AsyncClient,
    ) -> None:
        """Test the /users/me/credentials endpoint with a non-existent user."""

        request_data = RotateCredentialsRequest(**_valid_rotate_payload())

        response = await client.put(
            "/users/me/credentials", json=request_data.model_dump(mode="json")
        )

        assert response.status_code == HTTPStatus.NOT_FOUND
        assert response.json()["code"] == "USER_NOT_FOUND"

    @pytest.mark.parametrize(
        "invalid_request_data",
        [
            {},  # Missing all required fields
            _valid_rotate_payload(user_id=""),
            _valid_rotate_payload(user_id="not-a-uuid"),
            _valid_rotate_payload(current_authentication_key=""),
            _valid_rotate_payload(new_authentication_key=""),
            _valid_rotate_payload(
                new_authentication_key=NON_CANONICAL_AUTHENTICATION_KEY
            ),
            _valid_rotate_payload(new_salt=""),
            _valid_rotate_payload(new_salt=OVERSIZED_SALT),
            _valid_rotate_payload(new_salt=NEW_SALT[:-1]),  # 43 characters
            _valid_rotate_payload(new_salt=NEW_SALT + "A"),  # 45 characters
            _valid_rotate_payload(new_salt=base64.b64encode(b"b" * 31).decode()),
            _valid_rotate_payload(new_salt=base64.b64encode(b"b" * 33).decode()),
            _valid_rotate_payload(new_salt=NEW_SALT[:-2] + "9="),  # non-canonical
            _valid_rotate_payload(
                current_authentication_key=OVERSIZED_AUTHENTICATION_KEY
            ),
            _valid_rotate_payload(new_authentication_key=OVERSIZED_AUTHENTICATION_KEY),
            _valid_rotate_payload(new_kdf_memory_kb=-1),
            _valid_rotate_payload(new_kdf_memory_kb=0),
            _valid_rotate_payload(new_kdf_memory_kb=65_535),
            _valid_rotate_payload(new_kdf_memory_kb=1_048_577),
            _valid_rotate_payload(new_kdf_iterations=-1),
            _valid_rotate_payload(new_kdf_iterations=0),
            _valid_rotate_payload(new_kdf_iterations=2),
            _valid_rotate_payload(new_kdf_iterations=11),
            _valid_rotate_payload(new_kdf_parallelism=-1),
            _valid_rotate_payload(new_kdf_parallelism=0),
        ],
    )
    async def test_rotate_credentials_with_invalid_request(
        self,
        client: AsyncClient,
        invalid_request_data: dict[str, Any],
    ) -> None:
        """Test the /users/me/credentials endpoint with an invalid request."""

        response = await client.put("/users/me/credentials", json=invalid_request_data)

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert response.json()["code"] == "VALIDATION_ERROR"

    async def test_rotate_credentials_with_broken_request(
        self, client: AsyncClient
    ) -> None:
        """Test the /users/me/credentials endpoint with a broken request."""

        response = await client.put(
            "/users/me/credentials",
            content="{bad-json",
            headers={"Content-Type": "application/json"},
        )

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert response.json()["code"] == "VALIDATION_ERROR"


class TestUsernameBlindIndex:
    """The server stores and queries only the keyed index of the lookup value."""

    async def test_registration_stores_the_keyed_index_not_the_lookup_value(
        self, client: AsyncClient, db_session: AsyncSession
    ) -> None:
        payload = _valid_register_payload(username_hash=EXISTING_USER_LOOKUP_VALUE)

        response = await client.post("/users", json=payload)

        assert response.status_code == HTTPStatus.CREATED
        stored_indexes = (
            await db_session.scalars(select(UserModel.username_index))
        ).all()
        assert stored_indexes == [_username_index_of(EXISTING_USER_LOOKUP_VALUE).value]
        assert EXISTING_USER_LOOKUP_VALUE not in stored_indexes

    async def test_user_stored_under_the_raw_lookup_value_is_not_found(
        self,
        client: AsyncClient,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        """A row keyed by the client value, as before ADR-009, must not match."""
        await create_registered_user(username_index=EXISTING_USER_LOOKUP_VALUE)

        response = await _post_login(
            client, EXISTING_USER_LOOKUP_VALUE, DEFAULT_AUTHENTICATION_KEY
        )

        assert response.status_code == HTTPStatus.UNAUTHORIZED

    async def test_second_registration_with_the_same_lookup_value_conflicts(
        self, client: AsyncClient
    ) -> None:
        payload = _valid_register_payload(username_hash=EXISTING_USER_LOOKUP_VALUE)

        first = await client.post("/users", json=payload)
        second = await client.post("/users", json=payload)

        assert first.status_code == HTTPStatus.CREATED
        assert second.status_code == HTTPStatus.CONFLICT
        assert second.json()["code"] == "USER_ALREADY_EXISTS"

    async def test_lookup_value_and_index_never_reach_logs_or_responses(
        self, client: AsyncClient, caplog: pytest.LogCaptureFixture
    ) -> None:
        payload = _valid_register_payload(username_hash=EXISTING_USER_LOOKUP_VALUE)
        username_index = _username_index_of(EXISTING_USER_LOOKUP_VALUE).value

        with caplog.at_level(logging.DEBUG):
            responses = [
                await client.post("/users", json=payload),
                await client.post("/users", json=payload),
                await _post_login_options(client, EXISTING_USER_LOOKUP_VALUE),
                await _post_login(
                    client, EXISTING_USER_LOOKUP_VALUE, payload["authentication_key"]
                ),
                await _post_login(
                    client, EXISTING_USER_LOOKUP_VALUE, OTHER_AUTHENTICATION_KEY
                ),
            ]

        for username_value in (EXISTING_USER_LOOKUP_VALUE, username_index):
            assert username_value not in caplog.text
            for response in responses:
                assert username_value not in response.text


class TestSaltValidationErrors:
    """A malformed salt is rejected with 422 before any lookup."""

    async def test_register_user_rejects_a_malformed_salt_with_422(
        self, client: AsyncClient
    ) -> None:
        response = await client.post(
            "/users", json=_valid_register_payload(salt=VALID_SALT + "A")
        )

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert response.json()["code"] == "VALIDATION_ERROR"

    async def test_rotate_credentials_rejects_a_malformed_salt_with_422(
        self,
        client: AsyncClient,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        existing_user = await create_registered_user()

        payload = _valid_rotate_payload(
            user_id=str(existing_user.id.value), new_salt=NEW_SALT + "A"
        )
        response = await client.put("/users/me/credentials", json=payload)

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert response.json()["code"] == "VALIDATION_ERROR"

    async def test_rotation_rejection_of_a_malformed_salt_does_not_reveal_user_id(
        self,
        client: AsyncClient,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        """A malformed salt must fail the same way for any user id."""
        existing_user = await create_registered_user()

        for_existing_user = await client.put(
            "/users/me/credentials",
            json=_valid_rotate_payload(
                user_id=str(existing_user.id.value), new_salt=NEW_SALT + "A"
            ),
        )
        for_unknown_user = await client.put(
            "/users/me/credentials", json=_valid_rotate_payload(new_salt=NEW_SALT + "A")
        )

        assert for_existing_user.status_code == for_unknown_user.status_code
        assert for_existing_user.json() == for_unknown_user.json()


class TestAuthenticationKeyConfidentiality:
    """The Authentication Key is a live credential: no response or log carries it."""

    @pytest.mark.parametrize(
        ("method", "path", "payload"),
        [
            (
                "POST",
                "/auth/login",
                {
                    "username_hash": UNKNOWN_USERNAME_HASH,
                    "authentication_key": NON_CANONICAL_AUTHENTICATION_KEY,
                },
            ),
            (
                "POST",
                "/users",
                _valid_register_payload(
                    authentication_key=NON_CANONICAL_AUTHENTICATION_KEY
                ),
            ),
            (
                "PUT",
                "/users/me/credentials",
                _valid_rotate_payload(
                    current_authentication_key=NON_CANONICAL_AUTHENTICATION_KEY
                ),
            ),
            (
                "PUT",
                "/users/me/credentials",
                _valid_rotate_payload(
                    new_authentication_key=NON_CANONICAL_AUTHENTICATION_KEY
                ),
            ),
        ],
        ids=["login", "register", "rotate", "rotate-new"],
    )
    async def test_a_rejected_key_is_not_echoed_in_the_response(
        self,
        client: AsyncClient,
        method: str,
        path: str,
        payload: dict[str, Any],
    ) -> None:
        response = await client.request(method, path, json=payload)

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert NON_CANONICAL_AUTHENTICATION_KEY not in response.text

    async def test_a_login_failing_on_a_corrupted_record_does_not_log_the_key(
        self,
        non_raising_client: AsyncClient,
        create_registered_user: Callable[..., Awaitable[User]],
        corrupt_user_record: Callable[[UserId], Awaitable[None]],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        existing_user = await create_registered_user()
        await corrupt_user_record(existing_user.id)

        with caplog.at_level(logging.ERROR):
            response = await _post_login(
                non_raising_client,
                EXISTING_USER_LOOKUP_VALUE,
                DEFAULT_AUTHENTICATION_KEY,
            )

        assert response.status_code == HTTPStatus.INTERNAL_SERVER_ERROR
        # The log carries the full traceback, including the chained cause.
        assert caplog.text
        for secret in (DEFAULT_AUTHENTICATION_KEY, *sensitive_values(existing_user)):
            assert secret not in caplog.text
            assert secret not in response.text


class TestConcurrentModification:
    """Optimistic-locking conflicts surfaced through the HTTP API."""

    async def test_rotate_credentials_returns_409_when_user_changed_concurrently(
        self,
        client: AsyncClient,
        session_factory: async_sessionmaker[AsyncSession],
        create_registered_user: Callable[..., Awaitable[User]],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Inject a competing write between the use case's read and its update.

        Relies on the use case reading through ``find_by_id``, and on
        ``session_factory`` sharing one connection (savepoint mode), so the
        competing session sees the user created by the fixture.
        """
        existing_user = await create_registered_user()
        original_find_by_id = SqlAlchemyUserRepository.find_by_id

        async def find_then_lose_the_race(
            repository: SqlAlchemyUserRepository, user_id: UserId
        ) -> User | None:
            user = await original_find_by_id(repository, user_id)
            await _commit_competing_write(session_factory, user_id.value)
            return user

        monkeypatch.setattr(
            SqlAlchemyUserRepository, "find_by_id", find_then_lose_the_race
        )

        response = await client.put(
            "/users/me/credentials",
            json=_valid_rotate_payload(user_id=str(existing_user.id.value)),
        )

        assert response.status_code == HTTPStatus.CONFLICT
        assert response.json()["code"] == "USER_CONCURRENT_MODIFICATION"
        assert str(existing_user.id.value) not in response.text


class TestCorruptedRecord:
    """A stored row that violates domain rules is a server fault, not a client one."""

    async def test_login_options_returns_500_and_logs_when_stored_user_is_corrupted(
        self,
        non_raising_client: AsyncClient,
        create_registered_user: Callable[..., Awaitable[User]],
        corrupt_user_record: Callable[[UserId], Awaitable[None]],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        existing_user = await create_registered_user()
        await corrupt_user_record(existing_user.id)

        with caplog.at_level(logging.ERROR):
            response = await non_raising_client.post(
                "/auth/login-options",
                json={"username_hash": EXISTING_USER_LOOKUP_VALUE},
            )

        assert response.status_code == HTTPStatus.INTERNAL_SERVER_ERROR
        assert response.json()["code"] == "INTERNAL_SERVER_ERROR"
        assert "KdfConfiguration" not in response.text
        error_records = [r for r in caplog.records if r.levelno == logging.ERROR]
        assert len(error_records) == 1
        # The log carries the full traceback, including the chained cause.
        for sensitive_value in (
            *sensitive_values(existing_user),
            EXISTING_USER_LOOKUP_VALUE,
        ):
            assert sensitive_value not in caplog.text


class TestDatabaseUnavailable:
    """Every endpoint reports a lost database as 503, not as a generic 500."""

    @pytest.mark.parametrize(
        ("method", "path", "payload"),
        [
            ("POST", "/auth/login-options", {"username_hash": "a" * 42 + "A="}),
            (
                "POST",
                "/auth/login",
                {
                    "username_hash": "a" * 42 + "A=",
                    "authentication_key": DEFAULT_AUTHENTICATION_KEY,
                },
            ),
            ("POST", "/users", _valid_register_payload()),
            ("PUT", "/users/me/credentials", _valid_rotate_payload()),
        ],
    )
    async def test_endpoint_returns_503_when_database_is_unreachable(
        self,
        unreachable_database_client: AsyncClient,
        method: str,
        path: str,
        payload: dict[str, Any],
    ) -> None:
        response = await unreachable_database_client.request(method, path, json=payload)

        assert response.status_code == HTTPStatus.SERVICE_UNAVAILABLE
        assert response.json()["code"] == "DATABASE_UNAVAILABLE"
        assert "SELECT 1" not in response.text
        assert "connection lost" not in response.text
