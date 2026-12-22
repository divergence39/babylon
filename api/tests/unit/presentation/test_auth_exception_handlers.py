from http import HTTPStatus

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient, Response

from babylon.auth.application.exceptions import UserNotFoundError
from babylon.auth.domain.exceptions import (
    InvalidCredentialsError,
    InvalidSessionError,
    UserAlreadyExistsError,
    UserConcurrencyError,
    UserValidationError,
)
from babylon.auth.presentation.error_details import AUTH_ERROR_DETAILS
from babylon.shared.domain.exceptions import DomainError
from babylon.shared.presentation.exception_handlers import register_exception_handlers


async def _response_to(error: DomainError) -> Response:
    """Return what a client receives when a route raises the error."""
    app = FastAPI()
    register_exception_handlers(app, error_details=AUTH_ERROR_DETAILS)

    @app.get("/")
    def raise_error() -> None:
        raise error

    async with AsyncClient(
        base_url="http://testserver", transport=ASGITransport(app=app)
    ) as client:
        return await client.get("/")


class TestAuthExceptionHandlers:
    @pytest.mark.parametrize(
        ("error", "expected_status", "expected_body"),
        [
            pytest.param(
                InvalidCredentialsError(),
                HTTPStatus.UNAUTHORIZED,
                {
                    "code": "INVALID_CREDENTIALS",
                    "detail": "Invalid authentication credentials provided.",
                },
                id="invalid-credentials",
            ),
            pytest.param(
                InvalidSessionError(),
                HTTPStatus.UNAUTHORIZED,
                {
                    "code": "INVALID_SESSION",
                    "detail": "Authentication required or session expired.",
                },
                id="invalid-session",
            ),
            pytest.param(
                UserNotFoundError(user_id="nonexistent_user"),
                HTTPStatus.NOT_FOUND,
                {
                    "code": "USER_NOT_FOUND",
                    "detail": "Requested user was not found.",
                },
                id="user-not-found",
            ),
            pytest.param(
                UserAlreadyExistsError(),
                HTTPStatus.CONFLICT,
                {
                    "code": "USER_ALREADY_EXISTS",
                    "detail": "User with given username already exists.",
                },
                id="user-already-exists",
            ),
            pytest.param(
                UserConcurrencyError(user_id="contended_user"),
                HTTPStatus.CONFLICT,
                {
                    "code": "USER_CONCURRENT_MODIFICATION",
                    "detail": (
                        "User was modified concurrently. "
                        "Reload and retry the operation."
                    ),
                },
                id="user-concurrency",
            ),
            pytest.param(
                UserValidationError("must be well-formed."),
                HTTPStatus.UNPROCESSABLE_CONTENT,
                {
                    "code": "VALIDATION_ERROR",
                    "detail": "Validation failed for User: must be well-formed.",
                },
                id="user-validation",
            ),
        ],
    )
    async def test_an_auth_error_answers_with_its_own_status_code_and_detail(
        self,
        error: DomainError,
        expected_status: HTTPStatus,
        expected_body: dict[str, str],
    ) -> None:
        response = await _response_to(error)

        assert response.status_code == expected_status
        assert response.json() == expected_body

    @pytest.mark.parametrize(
        "error",
        [
            pytest.param(InvalidCredentialsError(), id="invalid-credentials"),
            pytest.param(InvalidSessionError(), id="invalid-session"),
        ],
    )
    async def test_every_401_challenges_the_client_with_the_bearer_scheme(
        self, error: DomainError
    ) -> None:
        response = await _response_to(error)

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert response.headers["WWW-Authenticate"] == "Bearer"

    async def test_a_user_not_found_error_does_not_reveal_the_user_id(self) -> None:
        response = await _response_to(UserNotFoundError(user_id="nonexistent_user"))

        assert response.status_code == HTTPStatus.NOT_FOUND
        assert "nonexistent_user" not in response.text

    async def test_a_concurrency_error_does_not_reveal_the_user_id(self) -> None:
        response = await _response_to(UserConcurrencyError(user_id="contended_user"))

        assert response.status_code == HTTPStatus.CONFLICT
        assert "contended_user" not in response.text
