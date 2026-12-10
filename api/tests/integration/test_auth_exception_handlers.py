from collections.abc import AsyncGenerator
from http import HTTPStatus

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from babylon.auth.application.exceptions import (
    UserNotFoundError,
)
from babylon.auth.domain.exceptions import (
    InvalidCredentialsError,
)
from babylon.auth.domain.ports.user_repository import UserAlreadyExistsError
from babylon.auth.presentation.exception_handlers import (
    register_auth_exception_handlers,
)


@pytest.fixture
def dummy_app() -> FastAPI:
    """Create a dummy FastAPI application for testing."""
    app = FastAPI()
    register_auth_exception_handlers(app)

    @app.get("/test/invalid-credentials")
    def raise_invalid_credentials():
        raise InvalidCredentialsError()

    @app.get("/test/user-not-found")
    def raise_user_not_found():
        user_id = "nonexistent_user"
        raise UserNotFoundError(user_id=user_id)

    @app.get("/test/user-already-exists")
    def raise_user_already_exists():
        username_hash = "existing_user"
        raise UserAlreadyExistsError(username_hash=username_hash)

    return app


@pytest.fixture
async def async_client(dummy_app: FastAPI) -> AsyncGenerator[AsyncClient]:
    """Create an asynchronous HTTP client for testing."""
    async with AsyncClient(
        base_url="http://testserver", transport=ASGITransport(app=dummy_app)
    ) as client:
        yield client


class TestAuthExceptionHandlers:
    """Verify that the auth exception handlers are correctly registered,
    and return the expected responses."""

    @pytest.mark.parametrize(
        ("route", "expected_status", "expected_code"),
        [
            (
                "/test/invalid-credentials",
                HTTPStatus.UNAUTHORIZED,
                "INVALID_CREDENTIALS",
            ),
            ("/test/user-not-found", HTTPStatus.NOT_FOUND, "USER_NOT_FOUND"),
            ("/test/user-already-exists", HTTPStatus.CONFLICT, "USER_ALREADY_EXISTS"),
        ],
    )
    async def test_domain_exceptions_map_to_http_responses(
        self,
        async_client: AsyncClient,
        route: str,
        expected_status: HTTPStatus,
        expected_code: str,
    ) -> None:
        response = await async_client.get(route)

        assert response.status_code == expected_status
        body = response.json()
        assert body["code"] == expected_code
        assert isinstance(body["detail"], str)
        assert len(body["detail"]) > 0
