"""The single place where exceptions are mapped to HTTP responses."""

import logging
from collections.abc import Awaitable, Callable, Mapping
from typing import Final

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from babylon.shared.domain.exceptions import (
    AuthenticationError,
    ConflictError,
    DomainError,
    DomainValidationError,
    NotFoundError,
)
from babylon.shared.infrastructure.database.exceptions import DatabaseUnavailableError
from babylon.shared.presentation.error_response import error_response

logger = logging.getLogger(__name__)

# A domain error takes the status of its root, so a new error needs no change
# here. A domain error outside every root is a bug and surfaces as a 500.
STATUS_CODE_BY_ROOT: Final[dict[type[DomainError], int]] = {
    DomainValidationError: status.HTTP_422_UNPROCESSABLE_CONTENT,
    AuthenticationError: status.HTTP_401_UNAUTHORIZED,
    NotFoundError: status.HTTP_404_NOT_FOUND,
    ConflictError: status.HTTP_409_CONFLICT,
}

# Headers a response must carry, by root. Every 401 needs a challenge (RFC 9110
# section 15.5.2); the API authenticates with bearer tokens (RFC 6750 section 3),
# the login's invalid credentials included.
HEADERS_BY_ROOT: Final[dict[type[DomainError], Mapping[str, str]]] = {
    AuthenticationError: {"WWW-Authenticate": "Bearer"},
}


def register_exception_handlers(app: FastAPI, error_details: Mapping[str, str]) -> None:
    """Register the handlers that turn every exception into an HTTP response.

    Args:
        app: The application to register the handlers on.
        error_details: The client-facing description of each domain error, keyed
            by error code. Validation errors are the exception: they describe
            the rule they enforce.
    """

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        errors = "; ".join(
            f"{'.'.join(str(loc) for loc in err['loc'])}: {err['msg']}"
            for err in exc.errors()
        )

        return error_response(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            code="VALIDATION_ERROR",
            detail=errors,
        )

    for root, status_code in STATUS_CODE_BY_ROOT.items():
        app.exception_handler(root)(
            _build_domain_error_handler(
                status_code, error_details, HEADERS_BY_ROOT.get(root)
            )
        )

    @app.exception_handler(DatabaseUnavailableError)
    async def database_unavailable_exception_handler(
        request: Request, exc: DatabaseUnavailableError
    ) -> JSONResponse:
        # Only the cause type is logged: driver messages embed SQL parameters,
        # which may contain credential hashes.
        logger.error(
            "Database unavailable: %s %s (cause: %s)",
            request.method,
            request.url.path,
            type(exc.__cause__).__name__,
        )
        return error_response(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            code="DATABASE_UNAVAILABLE",
            # A write may have been applied: DatabaseUnavailableError explains why.
            detail=(
                "The service is temporarily unavailable. "
                "A requested change may have been applied."
            ),
        )

    @app.exception_handler(Exception)
    async def generic_exception_handler(
        request: Request, exc: Exception
    ) -> JSONResponse:
        logger.error(
            "Unhandled exception occurred: %s %s",
            request.method,
            request.url.path,
            exc_info=exc,
        )
        return error_response(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            code="INTERNAL_SERVER_ERROR",
            detail="An unexpected error occurred.",
        )


def _build_domain_error_handler(
    status_code: int,
    error_details: Mapping[str, str],
    headers: Mapping[str, str] | None,
) -> Callable[[Request, DomainError], Awaitable[JSONResponse]]:
    async def domain_exception_handler(
        _request: Request, exc: DomainError
    ) -> JSONResponse:
        return error_response(
            status_code=status_code,
            code=exc.code,
            detail=_client_detail(exc, error_details),
            headers=headers,
        )

    return domain_exception_handler


def _client_detail(exc: DomainError, error_details: Mapping[str, str]) -> str:
    if isinstance(exc, DomainValidationError):
        # Domain reasons are static, human-readable rules and never echo the
        # rejected value, so they are safe to return to the client.
        return exc.message
    # Other messages may name identifiers for diagnosis, so the client gets the
    # description registered for the error code instead. A missing entry raises
    # KeyError on purpose, which yields the generic 500: test_every_error_code_
    # has_a_client_detail guards it, so do not soften this into .get().
    return error_details[exc.code]
