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
    UserValidationError,
)
from babylon.auth.domain.ports.user_repository import (
    UserAlreadyExistsError,
    UserConcurrencyError,
)
from babylon.auth.presentation.exception_handlers import (
    register_auth_exception_handlers,
)
from babylon.shared.presentation.exception_handlers import (
    register_shared_exception_handlers,
)


@pytest.fixture
def dummy_app() -> FastAPI:
    """Create a dummy FastAPI application for testing."""
    app = FastAPI()
    # Shared handlers are registered too: InvalidCredentialsError is a
    # DomainValidationError and must keep its own 401 mapping.
    register_shared_exception_handlers(app)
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

    @app.get("/test/user-concurrency")
    def raise_user_concurrency():
        raise UserConcurrencyError(user_id="contended_user")

    @app.get("/test/user-validation")
    def raise_user_validation():
        reason = "must be well-formed."
        raise UserValidationError(reason)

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
            (
                "/test/user-concurrency",
                HTTPStatus.CONFLICT,
                "USER_CONCURRENT_MODIFICATION",
            ),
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

    async def test_concurrency_error_does_not_leak_user_id(
        self, async_client: AsyncClient
    ) -> None:
        response = await async_client.get("/test/user-concurrency")

        assert "contended_user" not in response.text

    async def test_other_domain_validation_errors_fall_back_to_shared_handler(
        self, async_client: AsyncClient
    ) -> None:
        response = await async_client.get("/test/user-validation")

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert response.json()["code"] == "VALIDATION_ERROR"
