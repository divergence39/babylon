import logging
from collections.abc import AsyncGenerator
from http import HTTPStatus

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from pydantic import BaseModel
from starlette.exceptions import HTTPException

from babylon.shared.domain.exceptions import DomainValidationError
from babylon.shared.infrastructure.database.exceptions import DatabaseUnavailableError
from babylon.shared.presentation.exception_handlers import register_exception_handlers

_SENSITIVE_DIAGNOSTIC = "sensitive diagnostic"
_DATABASE_DRIVER_DIAGNOSTIC = "SELECT ... WHERE authentication_verifier = 'leaky-value'"
_HEADER_VALUE = "qx7-header-value-zk9"
_QUERY_VALUE = "wv5-query-value-jd8"
_BODY_VALUE = "hb2-body-value-mq4"
_PATH_VALUE = "tn3-path-value-rc6"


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

    @app.api_route("/test/database-unavailable", methods=["GET", "POST"])
    def raise_database_unavailable() -> None:
        raise DatabaseUnavailableError() from _DriverError(_DATABASE_DRIVER_DIAGNOSTIC)

    @app.get("/test/unlisted-framework-error")
    def raise_unlisted_framework_error() -> None:
        raise HTTPException(HTTPStatus.IM_A_TEAPOT, detail=_SENSITIVE_DIAGNOSTIC)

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
    async def test_an_invalid_request_answers_422_naming_the_field(
        self, client: AsyncClient
    ) -> None:
        response = await client.post(
            "/test/validation-error",
            json={"value": "not-an-integer"},
        )

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert response.json()["code"] == "VALIDATION_ERROR"
        assert "body.value" in response.json()["detail"]

    @pytest.mark.parametrize(
        "body",
        [
            pytest.param(
                b'{"value": "' + _BODY_VALUE.encode() + b'\xff"}', id="not-utf-8"
            ),
            pytest.param(
                b'{"value": ' + b"7" * 4301 + b"}", id="integer-over-4300-digits"
            ),
        ],
    )
    async def test_an_undecodable_body_answers_400_without_echoing_it(
        self, client: AsyncClient, body: bytes
    ) -> None:
        response = await client.post(
            "/test/validation-error",
            content=body,
            headers={"Content-Type": "application/json"},
        )

        assert response.status_code == HTTPStatus.BAD_REQUEST
        assert response.json() == {
            "code": "MALFORMED_BODY",
            "detail": "The request body could not be decoded.",
        }

    async def test_an_unknown_path_answers_404_without_echoing_it(
        self, client: AsyncClient
    ) -> None:
        response = await client.get(f"/test/{_PATH_VALUE}")

        assert response.status_code == HTTPStatus.NOT_FOUND
        assert response.json() == {
            "code": "PATH_NOT_FOUND",
            "detail": "The requested path does not exist.",
        }

    async def test_an_unsupported_method_answers_405_naming_the_allowed_ones(
        self, client: AsyncClient
    ) -> None:
        response = await client.get("/test/validation-error")

        assert response.status_code == HTTPStatus.METHOD_NOT_ALLOWED
        assert response.json() == {
            "code": "METHOD_NOT_ALLOWED",
            "detail": "The path does not support this method.",
        }
        assert response.headers["Allow"] == "POST"

    async def test_a_framework_error_without_a_text_of_ours_answers_a_generic_500(
        self, client: AsyncClient
    ) -> None:
        response = await client.get("/test/unlisted-framework-error")

        assert response.status_code == HTTPStatus.INTERNAL_SERVER_ERROR
        assert response.json() == {
            "code": "INTERNAL_SERVER_ERROR",
            "detail": "An unexpected error occurred.",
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

        errors = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
        assert any(
            "GET /test/database-unavailable" in message and "_DriverError" in message
            for message in errors
        )
        # Driver messages embed SQL parameters, which may contain credential hashes.
        assert _DATABASE_DRIVER_DIAGNOSTIC[:4] not in caplog.text
        assert _DATABASE_DRIVER_DIAGNOSTIC[-4:] not in caplog.text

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
                "/test/validation-error", json={"value": _BODY_VALUE}
            )

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert _BODY_VALUE[:4] not in caplog.text
        assert _BODY_VALUE[-4:] not in caplog.text

    async def test_the_headers_of_a_rejected_request_are_never_logged(
        self, client: AsyncClient, caplog: pytest.LogCaptureFixture
    ) -> None:
        """The Authorization header holds the session token."""
        with caplog.at_level(logging.DEBUG):
            response = await client.post(
                "/test/validation-error",
                json={"value": "not-an-integer"},
                headers={"Authorization": f"Bearer {_HEADER_VALUE}"},
            )

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert _HEADER_VALUE[:4] not in caplog.text
        assert _HEADER_VALUE[-4:] not in caplog.text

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
                headers={"Authorization": f"Bearer {_HEADER_VALUE}"},
                params={"filter": _QUERY_VALUE},
            )

        assert f"GET {route}" in caplog.text
        assert _HEADER_VALUE[:4] not in caplog.text
        assert _HEADER_VALUE[-4:] not in caplog.text
        assert _QUERY_VALUE[:4] not in caplog.text
        assert _QUERY_VALUE[-4:] not in caplog.text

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
            await client.post(route, json={"value": _BODY_VALUE})

        assert f"POST {route}" in caplog.text
        assert _BODY_VALUE[:4] not in caplog.text
        assert _BODY_VALUE[-4:] not in caplog.text
