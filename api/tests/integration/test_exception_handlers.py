import logging
from collections.abc import AsyncGenerator
from http import HTTPStatus

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from pydantic import BaseModel

from babylon.auth.application.exceptions import (
    UserNotFoundError,
)
from babylon.auth.domain.exceptions import (
    InvalidCredentialsError,
)
from babylon.auth.domain.ports.user_repository import UserAlreadyExistsError
from babylon.auth.presentation.exception_handlers import register_exception_handlers


class _DummyPayload(BaseModel):
    value: int


class _UnexpectedError(Exception):
    """A custom exception to simulate unexpected errors in tests."""


@pytest.fixture
def dummy_app() -> FastAPI:
    """Create a dummy FastAPI application for testing."""
    app = FastAPI()
    register_exception_handlers(app)

    @app.get("/test/invalid-credentials")
    def raise_invalid_credentials():
        raise InvalidCredentialsError()

    @app.get("/test/user-not-found")
    def raise_user_not_found():
        user_id = "nonexistent_user"
        raise UserNotFoundError(user_id=user_id)

    @app.post("/test/validation-error")
    def raise_validation_error(payload: _DummyPayload) -> dict[str, int]:
        return {"value": payload.value}

    @app.get("/test/unexpected-error")
    def raise_unexpected_error():
        raise _UnexpectedError()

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


class TestExceptionHandlers:
    """Verify that the exception handlers are correctly registered,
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

    async def test_validation_error_returns_uniform_payload(
        self,
        async_client: AsyncClient,
    ) -> None:
        response = await async_client.post(
            "/test/validation-error",
            json={"value": "not-an-integer"},
        )

        assert response.status_code == HTTPStatus.UNPROCESSABLE_ENTITY
        body = response.json()
        assert body["code"] == "VALIDATION_ERROR"
        assert isinstance(body["detail"], str)
        assert len(body["detail"]) > 0
        assert "body.value" in body["detail"]

    async def test_unexpected_error_returns_500(
        self,
        dummy_app: FastAPI,
    ) -> None:
        async with AsyncClient(
            base_url="http://testserver",
            transport=ASGITransport(app=dummy_app, raise_app_exceptions=False),
        ) as async_client:
            response = await async_client.get("/test/unexpected-error")

        assert response.status_code == HTTPStatus.INTERNAL_SERVER_ERROR
        body = response.json()
        assert body["code"] == "INTERNAL_SERVER_ERROR"
        assert isinstance(body["detail"], str)
        assert len(body["detail"]) > 0

    async def test_unexpected_error_is_logged_with_request_and_traceback(
        self,
        dummy_app: FastAPI,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        async with AsyncClient(
            base_url="http://testserver",
            transport=ASGITransport(app=dummy_app, raise_app_exceptions=False),
        ) as async_client:
            with caplog.at_level(logging.ERROR):
                await async_client.get("/test/unexpected-error")

        record = next(r for r in caplog.records if r.levelno == logging.ERROR)
        assert record.getMessage() == (
            "Unhandled exception occurred: GET /test/unexpected-error"
        )
        assert record.exc_info is not None
        assert isinstance(record.exc_info[1], _UnexpectedError)
