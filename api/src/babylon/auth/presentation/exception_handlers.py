"""Exception handlers for the authentication module."""

import logging

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from babylon.auth.application.exceptions import UserNotFoundError
from babylon.auth.domain.exceptions import InvalidCredentialsError
from babylon.auth.domain.ports.user_repository import UserAlreadyExistsError

logger = logging.getLogger(__name__)


def _error_response(status_code: int, code: str, detail: str) -> JSONResponse:
    """Helper function to create a standardized error response."""
    return JSONResponse(
        status_code=status_code,
        content={"code": code, "detail": detail},
    )


def register_exception_handlers(app: FastAPI) -> None:
    """Register exception handlers for the authentication module."""

    @app.exception_handler(InvalidCredentialsError)
    async def invalid_credentials_exception_handler(
        _request: Request, _exc: InvalidCredentialsError
    ) -> JSONResponse:
        return _error_response(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="INVALID_CREDENTIALS",
            detail="Invalid authentication credentials provided.",
        )

    @app.exception_handler(UserNotFoundError)
    async def user_not_found_exception_handler(
        _request: Request, _exc: UserNotFoundError
    ) -> JSONResponse:
        return _error_response(
            status_code=status.HTTP_404_NOT_FOUND,
            code="USER_NOT_FOUND",
            detail="Requested user was not found.",
        )

    @app.exception_handler(UserAlreadyExistsError)
    async def user_already_exists_exception_handler(
        _request: Request, _exc: UserAlreadyExistsError
    ) -> JSONResponse:
        return _error_response(
            status_code=status.HTTP_409_CONFLICT,
            code="USER_ALREADY_EXISTS",
            detail="User with given username already exists.",
        )

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        errors = "; ".join(
            f"{'.'.join(str(loc) for loc in err['loc'])}: {err['msg']}"
            for err in exc.errors()
        )

        return _error_response(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            code="VALIDATION_ERROR",
            detail=errors,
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
        return _error_response(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            code="INTERNAL_SERVER_ERROR",
            detail="An unexpected error occurred.",
        )
