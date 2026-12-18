from collections.abc import AsyncGenerator, Iterator
from http import HTTPStatus

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient

from babylon.auth.application.exceptions import UserNotFoundError
from babylon.auth.domain.exceptions import InvalidCredentialsError
from babylon.auth.presentation.error_details import AUTH_ERROR_DETAILS
from babylon.shared.domain.exceptions import (
    AuthenticationError,
    ConflictError,
    DomainError,
    DomainValidationError,
    NotFoundError,
)
from babylon.shared.presentation.error_response import error_response
from babylon.shared.presentation.exception_handlers import (
    HEADERS_BY_ROOT,
    STATUS_CODE_BY_ROOT,
    register_exception_handlers,
)

_SENSITIVE_DIAGNOSTIC = "sensitive diagnostic"
_ROOTS = (DomainValidationError, AuthenticationError, NotFoundError, ConflictError)


def _subclasses_of(root: type[DomainError]) -> Iterator[type[DomainError]]:
    for subclass in root.__subclasses__():
        yield subclass
        yield from _subclasses_of(subclass)


def _application_errors() -> list[type[DomainError]]:
    """Return the errors defined by the application, roots excluded."""
    return [
        error
        for error in _subclasses_of(DomainError)
        if error.__module__.startswith("babylon.") and error not in _ROOTS
    ]


_ERRORS = _application_errors()
_ERRORS_WITH_STATIC_DETAIL = [
    error for error in _ERRORS if not issubclass(error, DomainValidationError)
]


class TestExceptionMappingTables:
    def test_errors_of_every_layer_are_discovered(self) -> None:
        assert InvalidCredentialsError in _ERRORS_WITH_STATIC_DETAIL
        assert UserNotFoundError in _ERRORS_WITH_STATIC_DETAIL

    def test_every_root_has_a_status(self) -> None:
        assert set(STATUS_CODE_BY_ROOT) == set(_ROOTS)

    def test_authentication_errors_challenge_with_the_bearer_scheme(self) -> None:
        # RFC 9110 section 15.5.2: every 401 carries a challenge.
        assert HEADERS_BY_ROOT[AuthenticationError] == {"WWW-Authenticate": "Bearer"}

    def test_only_mapped_roots_have_headers(self) -> None:
        assert set(HEADERS_BY_ROOT) <= set(STATUS_CODE_BY_ROOT)

    @pytest.mark.parametrize("error", _ERRORS, ids=lambda error: error.__name__)
    def test_every_error_falls_under_a_mapped_root(
        self, error: type[DomainError]
    ) -> None:
        assert issubclass(error, tuple(STATUS_CODE_BY_ROOT))

    @pytest.mark.parametrize(
        "error", _ERRORS_WITH_STATIC_DETAIL, ids=lambda error: error.__name__
    )
    def test_every_error_code_has_a_client_detail(
        self, error: type[DomainError]
    ) -> None:
        assert AUTH_ERROR_DETAILS[error.code]

    def test_no_client_detail_is_left_without_an_error(self) -> None:
        codes = {error.code for error in _ERRORS_WITH_STATIC_DETAIL}

        assert set(AUTH_ERROR_DETAILS) == codes


class TestErrorOutsideEveryRoot:
    @pytest.fixture
    async def client(self) -> AsyncGenerator[AsyncClient]:
        app = FastAPI()
        register_exception_handlers(app, error_details={})

        @app.get("/rootless")
        def raise_rootless_error() -> None:
            raise DomainError(_SENSITIVE_DIAGNOSTIC)

        async with AsyncClient(
            base_url="http://testserver",
            transport=ASGITransport(app=app, raise_app_exceptions=False),
        ) as client:
            yield client

    async def test_it_yields_a_generic_500_without_details(
        self, client: AsyncClient
    ) -> None:
        response = await client.get("/rootless")

        assert response.status_code == HTTPStatus.INTERNAL_SERVER_ERROR
        assert response.json() == {
            "code": "INTERNAL_SERVER_ERROR",
            "detail": "An unexpected error occurred.",
        }
        assert _SENSITIVE_DIAGNOSTIC not in response.text


class TestErrorResponse:
    def test_it_carries_the_given_headers(self) -> None:
        response = error_response(401, "CODE", "detail", headers={"X-Test": "value"})

        assert response.headers["X-Test"] == "value"

    def test_it_carries_no_extra_header_by_default(self) -> None:
        response = error_response(401, "CODE", "detail")

        assert "www-authenticate" not in response.headers
