"""Application-wide exception handlers, independent of any bounded context."""

import logging

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from babylon.shared.domain.exceptions import DomainValidationError
from babylon.shared.infrastructure.database.exceptions import DatabaseUnavailableError
from babylon.shared.presentation.error_response import error_response

logger = logging.getLogger(__name__)


def register_shared_exception_handlers(app: FastAPI) -> None:
    """Register the exception handlers that apply to the whole application.

    Bounded contexts may register handlers for subclasses of the exceptions
    handled here: the most specific handler wins.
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

    @app.exception_handler(DomainValidationError)
    async def domain_validation_exception_handler(
        _request: Request, exc: DomainValidationError
    ) -> JSONResponse:
        # Domain reasons are static, human-readable rules and never echo the
        # rejected value, so they are safe to return to the client.
        return error_response(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            code="VALIDATION_ERROR",
            detail=exc.message,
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
            detail="The service is temporarily unavailable. Please retry later.",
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
