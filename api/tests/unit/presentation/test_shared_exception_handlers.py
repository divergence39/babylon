import logging
from collections.abc import AsyncGenerator
from http import HTTPStatus

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from pydantic import BaseModel

from babylon.shared.domain.exceptions import DomainValidationError
from babylon.shared.infrastructure.database.exceptions import DatabaseUnavailableError
from babylon.shared.presentation.exception_handlers import register_exception_handlers

_DATABASE_DRIVER_DIAGNOSTIC = "SELECT ... WHERE authentication_verifier = 'leaky-value'"


class _DummyPayload(BaseModel):
    value: int


class _UnexpectedError(Exception):
    """A custom exception to simulate unexpected errors in tests."""


class _DriverError(Exception):
    """Simulates a driver error whose message embeds SQL parameters."""


@pytest.fixture
def dummy_app() -> FastAPI:
    """Create a dummy FastAPI application for testing."""
    app = FastAPI()
    register_exception_handlers(app, error_details={})

    @app.post("/test/validation-error")
    def raise_validation_error(payload: _DummyPayload) -> dict[str, int]:
        return {"value": payload.value}

    @app.get("/test/unexpected-error")
    def raise_unexpected_error() -> None:
        raise _UnexpectedError()

    @app.get("/test/domain-validation-error")
    def raise_domain_validation_error() -> None:
        raise DomainValidationError("Widget", "must be shiny.")

    @app.get("/test/database-unavailable")
    def raise_database_unavailable() -> None:
        raise DatabaseUnavailableError() from _DriverError(_DATABASE_DRIVER_DIAGNOSTIC)

    return app


@pytest.fixture
async def async_client(dummy_app: FastAPI) -> AsyncGenerator[AsyncClient]:
    """Create an asynchronous HTTP client for testing."""
    async with AsyncClient(
        base_url="http://testserver", transport=ASGITransport(app=dummy_app)
    ) as client:
        yield client


class TestSharedExceptionHandlers:
    """Verify that the shared exception handlers are correctly registered,
    and return the expected responses."""

    async def test_validation_error_returns_uniform_payload(
        self,
        async_client: AsyncClient,
    ) -> None:
        response = await async_client.post(
            "/test/validation-error",
            json={"value": "not-an-integer"},
        )

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert response.json() == {
            "code": "VALIDATION_ERROR",
            "detail": (
                "body.value: Input should be a valid integer, "
                "unable to parse string as an integer"
            ),
        }

    async def test_domain_validation_error_returns_422_with_reason(
        self,
        async_client: AsyncClient,
    ) -> None:
        response = await async_client.get("/test/domain-validation-error")

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert response.json() == {
            "code": "VALIDATION_ERROR",
            "detail": "Validation failed for Widget: must be shiny.",
        }

    async def test_database_unavailable_returns_503_without_internals(
        self,
        async_client: AsyncClient,
    ) -> None:
        response = await async_client.get("/test/database-unavailable")

        assert response.status_code == HTTPStatus.SERVICE_UNAVAILABLE
        assert response.json() == {
            "code": "DATABASE_UNAVAILABLE",
            "detail": "The service is temporarily unavailable. Please retry later.",
        }
        assert _DATABASE_DRIVER_DIAGNOSTIC not in response.text

    async def test_database_unavailable_is_logged_without_driver_diagnostics(
        self,
        async_client: AsyncClient,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        # DEBUG level so that a leak through any log statement is caught.
        with caplog.at_level(logging.DEBUG):
            await async_client.get("/test/database-unavailable")

        error_records = [r for r in caplog.records if r.levelno == logging.ERROR]
        assert len(error_records) == 1
        message = error_records[0].getMessage()
        assert "GET /test/database-unavailable" in message
        assert "_DriverError" in message
        # Driver messages embed SQL parameters, which may contain credential hashes.
        assert _DATABASE_DRIVER_DIAGNOSTIC not in caplog.text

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
        assert response.json() == {
            "code": "INTERNAL_SERVER_ERROR",
            "detail": "An unexpected error occurred.",
        }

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

    async def test_a_rejected_request_body_is_never_logged(
        self,
        async_client: AsyncClient,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """A rejected body may hold an authentication key."""
        with caplog.at_level(logging.DEBUG):
            response = await async_client.post(
                "/test/validation-error", json={"value": "confidential-value"}
            )

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert "confidential-value" not in caplog.text

    async def test_the_headers_and_query_of_a_failed_request_are_never_logged(
        self,
        dummy_app: FastAPI,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """The Authorization header holds the session token."""
        async with AsyncClient(
            base_url="http://testserver",
            transport=ASGITransport(app=dummy_app, raise_app_exceptions=False),
        ) as async_client:
            # Limited to the application: the test client logs the URL it calls.
            with caplog.at_level(logging.DEBUG, logger="babylon"):
                await async_client.get(
                    "/test/unexpected-error",
                    headers={"Authorization": "Bearer confidential-token"},
                    params={"filter": "confidential-query"},
                )

        assert "Unhandled exception occurred" in caplog.text
        assert "confidential-token" not in caplog.text
        assert "confidential-query" not in caplog.text
