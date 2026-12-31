from http import HTTPStatus
from typing import Any

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from starlette.datastructures import State
from starlette.exceptions import HTTPException

from babylon.auth.application.exceptions import UserNotFoundError
from babylon.auth.domain.exceptions import (
    InvalidCredentialsError,
    InvalidSessionError,
    UserAlreadyExistsError,
    UserConcurrencyError,
)
from babylon.auth.presentation.error_details import AUTH_ERROR_DETAILS
from babylon.main import app
from babylon.shared.infrastructure.database.exceptions import DatabaseUnavailableError
from babylon.shared.infrastructure.rate_limiter import RateLimiter
from babylon.shared.presentation.exception_handlers import register_exception_handlers
from tests.fake_clock import FakeMonotonicClock

_GENERAL_CAPACITY = 60


@pytest.fixture
def schema() -> dict[str, Any]:
    return app.openapi()


def _error_responses(operation: dict[str, Any]) -> dict[int, dict[str, Any]]:
    return {
        int(status): response
        for status, response in operation["responses"].items()
        if int(status) >= 400
    }


class TestOpenApiSchema:
    def test_every_operation_lists_exactly_the_errors_it_can_answer(
        self, schema: dict[str, Any]
    ) -> None:
        listed_codes = {
            (method, path): {
                status: {
                    example["value"]["code"]
                    for example in response["content"]["application/json"]
                    .get("examples", {})
                    .values()
                }
                for status, response in _error_responses(operation).items()
            }
            for path, operations in schema["paths"].items()
            for method, operation in operations.items()
        }

        # Documented for client authors in docs/http-contract.md: update both.
        assert listed_codes == {
            ("post", "/auth/login-options"): {
                400: {"MALFORMED_BODY"},
                422: {"VALIDATION_ERROR"},
                429: {"TOO_MANY_REQUESTS"},
                500: {"INTERNAL_SERVER_ERROR"},
                503: {"DATABASE_UNAVAILABLE"},
            },
            ("post", "/auth/login"): {
                400: {"MALFORMED_BODY"},
                401: {"INVALID_CREDENTIALS"},
                422: {"VALIDATION_ERROR"},
                429: {"TOO_MANY_REQUESTS"},
                500: {"INTERNAL_SERVER_ERROR"},
                503: {"DATABASE_UNAVAILABLE"},
            },
            ("delete", "/auth/session"): {
                401: {"INVALID_SESSION"},
                429: {"TOO_MANY_REQUESTS"},
                500: {"INTERNAL_SERVER_ERROR"},
                503: {"DATABASE_UNAVAILABLE"},
            },
            ("post", "/users"): {
                400: {"MALFORMED_BODY"},
                409: {"USER_ALREADY_EXISTS"},
                422: {"VALIDATION_ERROR"},
                429: {"TOO_MANY_REQUESTS"},
                500: {"INTERNAL_SERVER_ERROR"},
                503: {"DATABASE_UNAVAILABLE"},
            },
            ("put", "/users/me/credentials"): {
                400: {"MALFORMED_BODY"},
                401: {"INVALID_SESSION", "INVALID_CREDENTIALS"},
                404: {"USER_NOT_FOUND"},
                409: {"USER_CONCURRENT_MODIFICATION"},
                422: {"VALIDATION_ERROR"},
                429: {"TOO_MANY_REQUESTS"},
                500: {"INTERNAL_SERVER_ERROR"},
                503: {"DATABASE_UNAVAILABLE"},
            },
        }

    @pytest.mark.parametrize(
        ("error", "method", "path"),
        [
            pytest.param(
                HTTPException(400), "post", "/auth/login", id="undecodable-body"
            ),
            pytest.param(
                InvalidCredentialsError(),
                "post",
                "/auth/login",
                id="invalid-credentials",
            ),
            pytest.param(
                InvalidSessionError(), "delete", "/auth/session", id="invalid-session"
            ),
            pytest.param(
                UserNotFoundError("user-id"),
                "put",
                "/users/me/credentials",
                id="user-not-found",
            ),
            pytest.param(
                UserConcurrencyError("user-id"),
                "put",
                "/users/me/credentials",
                id="concurrent-modification",
            ),
            pytest.param(
                UserAlreadyExistsError(), "post", "/users", id="user-already-exists"
            ),
            pytest.param(RuntimeError(), "post", "/auth/login", id="unexpected-error"),
            pytest.param(
                DatabaseUnavailableError(),
                "post",
                "/auth/login",
                id="database-unavailable",
            ),
        ],
    )
    async def test_a_documented_example_is_the_body_the_api_answers(
        self, schema: dict[str, Any], error: Exception, method: str, path: str
    ) -> None:
        failing_app = FastAPI()
        register_exception_handlers(failing_app, error_details=AUTH_ERROR_DETAILS)

        @failing_app.get("/failure")
        def fail() -> None:
            raise error

        transport = ASGITransport(app=failing_app, raise_app_exceptions=False)
        async with AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as client:
            response = await client.get("/failure")

        documented = schema["paths"][path][method]["responses"]
        content = documented[str(response.status_code)]["content"]
        examples = content["application/json"]["examples"]
        assert examples[response.json()["code"]]["value"] == response.json()

    def test_every_429_documents_the_wait_in_a_retry_after_header(
        self, schema: dict[str, Any]
    ) -> None:
        header_types = {
            (method, path): operation["responses"]
            .get("429", {})
            .get("headers", {})
            .get("Retry-After", {})
            .get("schema", {})
            .get("type")
            for path, operations in schema["paths"].items()
            for method, operation in operations.items()
        }

        assert header_types == dict.fromkeys(header_types, "integer")

    async def test_the_documented_429_example_is_the_body_the_api_answers(
        self, schema: dict[str, Any], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The application is shared by the whole process: leave its state as it was.
        monkeypatch.setattr(app, "state", State())
        app.state.rate_limiter = RateLimiter(FakeMonotonicClock())

        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://testserver"
        ) as client:
            # An unknown path falls under the general limit and needs no database.
            for _ in range(_GENERAL_CAPACITY):
                await client.get("/unknown")
            response = await client.get("/unknown")

        documented_bodies = {
            (method, path): operation["responses"]
            .get("429", {})
            .get("content", {})
            .get("application/json", {})
            .get("examples", {})
            .get("TOO_MANY_REQUESTS", {})
            .get("value")
            for path, operations in schema["paths"].items()
            for method, operation in operations.items()
        }
        assert response.status_code == HTTPStatus.TOO_MANY_REQUESTS
        assert documented_bodies == dict.fromkeys(documented_bodies, response.json())

    def test_every_error_response_has_the_common_body(
        self, schema: dict[str, Any]
    ) -> None:
        references = {
            (method, path, status): response["content"]["application/json"][
                "schema"
            ].get("$ref")
            for path, operations in schema["paths"].items()
            for method, operation in operations.items()
            for status, response in _error_responses(operation).items()
        }

        assert references == dict.fromkeys(
            references, "#/components/schemas/ErrorResponse"
        )

    def test_the_common_error_body_requires_a_code_and_a_detail(
        self, schema: dict[str, Any]
    ) -> None:
        body = schema["components"]["schemas"].get("ErrorResponse", {})
        fields = body.get("properties", {})

        assert {name: field["type"] for name, field in fields.items()} == {
            "code": "string",
            "detail": "string",
        }
        assert set(body["required"]) == {"code", "detail"}

    def test_the_username_hash_is_described_the_same_way_in_every_request(
        self, schema: dict[str, Any]
    ) -> None:
        schemas = schema["components"]["schemas"]
        descriptions = {
            request: schemas[request]["properties"]["username_hash"]["description"]
            for request in (
                "LoginOptionsRequest",
                "LoginRequest",
                "RegisterUserRequest",
            )
        }

        assert len(set(descriptions.values())) == 1, descriptions
