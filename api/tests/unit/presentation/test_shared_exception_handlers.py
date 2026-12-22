import logging
from collections.abc import AsyncGenerator
from http import HTTPStatus

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from pydantic import BaseModel

from babylon.shared.domain.exceptions import DomainError, DomainValidationError
from babylon.shared.infrastructure.database.exceptions import DatabaseUnavailableError
from babylon.shared.presentation.exception_handlers import register_exception_handlers

_SENSITIVE_DIAGNOSTIC = "sensitive diagnostic"
_DATABASE_DRIVER_DIAGNOSTIC = "SELECT ... WHERE authentication_verifier = 'leaky-value'"


class _DummyPayload(BaseModel):
    value: int


class _UnexpectedError(Exception):
    """Stands for any error that the application does not expect."""


class _DriverError(Exception):
    """Simulates a driver error whose message embeds SQL parameters."""


@pytest.fixture
def dummy_app() -> FastAPI:
    app = FastAPI()
    register_exception_handlers(app, error_details={})

    @app.post("/test/validation-error")
    def raise_validation_error(payload: _DummyPayload) -> dict[str, int]:
        return {"value": payload.value}

    @app.api_route("/test/unexpected-error", methods=["GET", "POST"])
    def raise_unexpected_error() -> None:
        raise _UnexpectedError(_SENSITIVE_DIAGNOSTIC)

    @app.get("/test/domain-validation-error")
    def raise_domain_validation_error() -> None:
        raise DomainValidationError("Widget", "must be shiny.")

    @app.get("/test/rootless-domain-error")
    def raise_rootless_domain_error() -> None:
        raise DomainError(_SENSITIVE_DIAGNOSTIC)

    @app.api_route("/test/database-unavailable", methods=["GET", "POST"])
    def raise_database_unavailable() -> None:
        raise DatabaseUnavailableError() from _DriverError(_DATABASE_DRIVER_DIAGNOSTIC)

    return app


@pytest.fixture
async def client(dummy_app: FastAPI) -> AsyncGenerator[AsyncClient]:
    # The server raises an unmapped error again once it has answered: without
    # raise_app_exceptions=False, the client would raise it instead of the response.
    async with AsyncClient(
        base_url="http://testserver",
        transport=ASGITransport(app=dummy_app, raise_app_exceptions=False),
    ) as client:
        yield client


class TestSharedExceptionHandlers:
    async def test_an_invalid_request_answers_422_naming_the_field_and_the_rule(
        self, client: AsyncClient
    ) -> None:
        response = await client.post(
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

    async def test_a_domain_validation_error_answers_422_with_its_reason(
        self, client: AsyncClient
    ) -> None:
        response = await client.get("/test/domain-validation-error")

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert response.json() == {
            "code": "VALIDATION_ERROR",
            "detail": "Validation failed for Widget: must be shiny.",
        }

    async def test_an_unavailable_database_answers_503_without_internals(
        self, client: AsyncClient
    ) -> None:
        response = await client.get("/test/database-unavailable")

        assert response.status_code == HTTPStatus.SERVICE_UNAVAILABLE
        assert response.json() == {
            "code": "DATABASE_UNAVAILABLE",
            "detail": (
                "The service is temporarily unavailable. "
                "A requested change may have been applied."
            ),
        }
        assert _DATABASE_DRIVER_DIAGNOSTIC not in response.text

    async def test_an_unavailable_database_is_logged_without_driver_diagnostics(
        self, client: AsyncClient, caplog: pytest.LogCaptureFixture
    ) -> None:
        # DEBUG level so that a leak through any log statement is caught.
        with caplog.at_level(logging.DEBUG):
            await client.get("/test/database-unavailable")

        error_records = [r for r in caplog.records if r.levelno == logging.ERROR]
        assert len(error_records) == 1
        message = error_records[0].getMessage()
        assert "GET /test/database-unavailable" in message
        assert "_DriverError" in message
        # Driver messages embed SQL parameters, which may contain credential hashes.
        assert _DATABASE_DRIVER_DIAGNOSTIC not in caplog.text

    async def test_an_unexpected_error_answers_a_generic_500_without_details(
        self, client: AsyncClient
    ) -> None:
        response = await client.get("/test/unexpected-error")

        assert response.status_code == HTTPStatus.INTERNAL_SERVER_ERROR
        assert response.json() == {
            "code": "INTERNAL_SERVER_ERROR",
            "detail": "An unexpected error occurred.",
        }
        assert _SENSITIVE_DIAGNOSTIC not in response.text

    async def test_a_rootless_domain_error_answers_a_generic_500_without_details(
        self, client: AsyncClient
    ) -> None:
        """Without a root it has no status of its own: it is a bug, not an answer."""
        response = await client.get("/test/rootless-domain-error")

        assert response.status_code == HTTPStatus.INTERNAL_SERVER_ERROR
        assert response.json() == {
            "code": "INTERNAL_SERVER_ERROR",
            "detail": "An unexpected error occurred.",
        }
        assert _SENSITIVE_DIAGNOSTIC not in response.text

    async def test_an_unexpected_error_is_logged_with_its_request_and_traceback(
        self, client: AsyncClient, caplog: pytest.LogCaptureFixture
    ) -> None:
        with caplog.at_level(logging.ERROR):
            await client.get("/test/unexpected-error")

        record = next(r for r in caplog.records if r.levelno == logging.ERROR)
        assert record.getMessage() == (
            "Unhandled exception occurred: GET /test/unexpected-error"
        )
        assert record.exc_info is not None
        assert isinstance(record.exc_info[1], _UnexpectedError)

    async def test_a_rejected_request_body_is_never_logged(
        self, client: AsyncClient, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A rejected body may hold an authentication key."""
        with caplog.at_level(logging.DEBUG):
            response = await client.post(
                "/test/validation-error", json={"value": "confidential-value"}
            )

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert "confidential-value" not in caplog.text

    @pytest.mark.parametrize(
        "route",
        [
            pytest.param("/test/unexpected-error", id="unexpected-error"),
            pytest.param("/test/database-unavailable", id="database-unavailable"),
        ],
    )
    async def test_the_headers_and_query_of_a_failed_request_are_never_logged(
        self, client: AsyncClient, caplog: pytest.LogCaptureFixture, route: str
    ) -> None:
        """The Authorization header holds the session token."""
        # Limited to the application: the test client logs the URL it calls.
        with caplog.at_level(logging.DEBUG, logger="babylon"):
            await client.get(
                route,
                headers={"Authorization": "Bearer confidential-token"},
                params={"filter": "confidential-query"},
            )

        assert f"GET {route}" in caplog.text
        assert "confidential-token" not in caplog.text
        assert "confidential-query" not in caplog.text

    @pytest.mark.parametrize(
        "route",
        [
            pytest.param("/test/unexpected-error", id="unexpected-error"),
            pytest.param("/test/database-unavailable", id="database-unavailable"),
        ],
    )
    async def test_the_body_of_a_failed_request_is_never_logged(
        self, client: AsyncClient, caplog: pytest.LogCaptureFixture, route: str
    ) -> None:
        """The body of a login or of a registration holds an authentication key."""
        with caplog.at_level(logging.DEBUG):
            await client.post(route, json={"value": "confidential-value"})

        assert f"POST {route}" in caplog.text
        assert "confidential-value" not in caplog.text
