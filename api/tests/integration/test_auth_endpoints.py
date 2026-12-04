from collections.abc import AsyncGenerator, Awaitable, Callable
from http import HTTPStatus
from typing import Any
from uuid import uuid7

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from babylon.auth.domain.entities import User
from babylon.auth.infrastructure.database.uow import SqlAlchemyUnitOfWork
from babylon.auth.presentation.dependencies import get_uow
from babylon.auth.presentation.schemas import (
    LoginOptionsRequest,
    LoginOptionsResponse,
    LoginRequest,
    LoginResponse,
    RegisterUserRequest,
    RotateCredentialsRequest,
)
from babylon.main import app

from .factories import UserFactory


@pytest.fixture
async def client(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncGenerator[AsyncClient]:
    """Provide a function-scoped FastAPI TestClient for the test application."""

    def override_get_uow() -> SqlAlchemyUnitOfWork:
        """Dependency injection for the SqlAlchemyUnitOfWork."""
        return SqlAlchemyUnitOfWork(session_factory=session_factory)

    app.dependency_overrides[get_uow] = override_get_uow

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
    """Provide an async factory to persist customized Users in the test DB."""

    async def _create(**overrides: Any) -> User:
        user = user_factory.build(**overrides)
        async with uow:
            await uow.users.add(user)
            await uow.commit()
        return user

    return _create


def _valid_register_payload(**overrides: Any) -> dict[str, Any]:
    """Provide a valid payload for registering a user."""
    return {
        "username_hash": "a" * 44,
        "server_auth_hash": "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$YQ",
        "salt": "a" * 32,
        "kdf_memory_kb": 65536,
        "kdf_iterations": 100,
        "kdf_parallelism": 8,
        **overrides,
    }


def _valid_rotate_payload(**overrides: Any) -> dict[str, Any]:
    """Provide a valid payload for rotating user credentials."""
    return {
        "user_id": str(uuid7()),
        "current_server_auth_hash": "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$YQ",
        "new_server_auth_hash": "$argon2id$v=19$m=65536,t=3,p=4$newsalt$NewHash",
        "new_salt": "b" * 32,
        "new_kdf_memory_kb": 65536,
        "new_kdf_iterations": 100,
        "new_kdf_parallelism": 4,
        **overrides,
    }


class TestGetLoginOptions:
    """Integration tests for the /auth/login-options endpoint."""

    async def test_get_login_options(
        self,
        client: AsyncClient,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        """Test the /auth/login-options endpoint."""

        existing_user = await create_registered_user()

        request_data = LoginOptionsRequest(
            username_hash=existing_user.username_hash.value
        )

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

    async def test_get_login_options_for_nonexistent_user(
        self,
        client: AsyncClient,
    ) -> None:
        """Test the /auth/login-options endpoint for a non-existent user."""

        request_data = LoginOptionsRequest(username_hash="a" * 44)

        response = await client.post(
            "/auth/login-options", json=request_data.model_dump(mode="json")
        )

        # It must return a plausible response to avoid user enumeration
        assert response.status_code == HTTPStatus.OK
        parsed = LoginOptionsResponse(**(response.json()))
        assert len(parsed.salt) > 0
        assert parsed.kdf_memory_kb > 0
        assert parsed.kdf_iterations > 0
        assert parsed.kdf_parallelism > 0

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
            username_hash=existing_user.username_hash.value,
            server_auth_hash=existing_user.server_authentication_hash.value,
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

        existing_user = await create_registered_user()

        request_data = LoginRequest(
            username_hash=existing_user.username_hash.value,
            server_auth_hash="$argon2id$v=19$m=65536,t=3,p=4$invalidsalt$invalidhash",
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
            username_hash="a" * 44,
            server_auth_hash="$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$YQ",
        )

        response = await client.post(
            "/auth/login", json=request_data.model_dump(mode="json")
        )

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert response.json()["code"] == "INVALID_CREDENTIALS"

    @pytest.mark.parametrize(
        "invalid_request_data",
        [
            {},
            {
                "username_hash": "",
                "server_auth_hash": "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$YQ",
            },
            {"username_hash": "a" * 44, "server_auth_hash": ""},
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

    async def test_register_user_with_existing_username(
        self,
        client: AsyncClient,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        """Test the /users endpoint with an existing username."""

        existing_user = await create_registered_user()

        request_data = RegisterUserRequest(
            **_valid_register_payload(username_hash=existing_user.username_hash.value)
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
            _valid_register_payload(server_auth_hash=""),
            _valid_register_payload(salt=""),
            _valid_register_payload(kdf_memory_kb=-1),
            _valid_register_payload(kdf_memory_kb=0),
            _valid_register_payload(kdf_iterations=-1),
            _valid_register_payload(kdf_iterations=0),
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
            **_valid_rotate_payload(
                user_id=str(existing_user.id.value),
                current_server_auth_hash=existing_user.server_authentication_hash.value,
            )
        )

        response = await client.put(
            "/users/me/credentials", json=request_data.model_dump(mode="json")
        )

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
                current_server_auth_hash="$argon2id$v=19$m=65536,t=3,p=4$invalidsalt$invalidhash",
            )
        )

        response = await client.put(
            "/users/me/credentials", json=request_data.model_dump(mode="json")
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
            _valid_rotate_payload(current_server_auth_hash=""),
            _valid_rotate_payload(new_server_auth_hash=""),
            _valid_rotate_payload(new_salt=""),
            _valid_rotate_payload(new_kdf_memory_kb=-1),
            _valid_rotate_payload(new_kdf_memory_kb=0),
            _valid_rotate_payload(new_kdf_iterations=-1),
            _valid_rotate_payload(new_kdf_iterations=0),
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
