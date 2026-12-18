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
    InvalidSessionError,
    UserAlreadyExistsError,
    UserConcurrencyError,
    UserValidationError,
)
from babylon.auth.presentation.error_details import AUTH_ERROR_DETAILS
from babylon.shared.presentation.exception_handlers import register_exception_handlers


@pytest.fixture
def dummy_app() -> FastAPI:
    """Create a dummy FastAPI application for testing."""
    app = FastAPI()
    register_exception_handlers(app, error_details=AUTH_ERROR_DETAILS)

    @app.get("/test/invalid-credentials")
    def raise_invalid_credentials():
        raise InvalidCredentialsError()

    @app.get("/test/invalid-session")
    def raise_invalid_session():
        raise InvalidSessionError()

    @app.get("/test/user-not-found")
    def raise_user_not_found():
        user_id = "nonexistent_user"
        raise UserNotFoundError(user_id=user_id)

    @app.get("/test/user-already-exists")
    def raise_user_already_exists():
        raise UserAlreadyExistsError()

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
        ("route", "expected_status", "expected_body"),
        [
            (
                "/test/invalid-credentials",
                HTTPStatus.UNAUTHORIZED,
                {
                    "code": "INVALID_CREDENTIALS",
                    "detail": "Invalid authentication credentials provided.",
                },
            ),
            (
                "/test/invalid-session",
                HTTPStatus.UNAUTHORIZED,
                {
                    "code": "INVALID_SESSION",
                    "detail": "Authentication required or session expired.",
                },
            ),
            (
                "/test/user-not-found",
                HTTPStatus.NOT_FOUND,
                {
                    "code": "USER_NOT_FOUND",
                    "detail": "Requested user was not found.",
                },
            ),
            (
                "/test/user-already-exists",
                HTTPStatus.CONFLICT,
                {
                    "code": "USER_ALREADY_EXISTS",
                    "detail": "User with given username already exists.",
                },
            ),
            (
                "/test/user-concurrency",
                HTTPStatus.CONFLICT,
                {
                    "code": "USER_CONCURRENT_MODIFICATION",
                    "detail": (
                        "User was modified concurrently. "
                        "Reload and retry the operation."
                    ),
                },
            ),
            (
                "/test/user-validation",
                HTTPStatus.UNPROCESSABLE_CONTENT,
                {
                    "code": "VALIDATION_ERROR",
                    "detail": "Validation failed for User: must be well-formed.",
                },
            ),
        ],
    )
    async def test_domain_exceptions_map_to_exact_http_responses(
        self,
        async_client: AsyncClient,
        route: str,
        expected_status: HTTPStatus,
        expected_body: dict[str, str],
    ) -> None:
        response = await async_client.get(route)

        assert response.status_code == expected_status
        assert response.json() == expected_body

    @pytest.mark.parametrize(
        "route", ["/test/invalid-credentials", "/test/invalid-session"]
    )
    async def test_every_401_challenges_the_client_with_the_bearer_scheme(
        self, async_client: AsyncClient, route: str
    ) -> None:
        response = await async_client.get(route)

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert response.headers["WWW-Authenticate"] == "Bearer"

    @pytest.mark.parametrize(
        "route",
        [
            "/test/user-not-found",
            "/test/user-already-exists",
            "/test/user-concurrency",
            "/test/user-validation",
        ],
    )
    async def test_other_errors_carry_no_challenge(
        self, async_client: AsyncClient, route: str
    ) -> None:
        response = await async_client.get(route)

        assert "WWW-Authenticate" not in response.headers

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
