"""Exception handlers for the authentication module."""

from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse

from babylon.auth.application.exceptions import UserNotFoundError
from babylon.auth.domain.exceptions import InvalidCredentialsError
from babylon.auth.domain.ports.user_repository import (
    UserAlreadyExistsError,
    UserConcurrencyError,
)
from babylon.shared.presentation.error_response import error_response


def register_auth_exception_handlers(app: FastAPI) -> None:
    """Register exception handlers for the authentication module."""

    @app.exception_handler(InvalidCredentialsError)
    async def invalid_credentials_exception_handler(
        _request: Request, _exc: InvalidCredentialsError
    ) -> JSONResponse:
        return error_response(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="INVALID_CREDENTIALS",
            detail="Invalid authentication credentials provided.",
        )

    @app.exception_handler(UserNotFoundError)
    async def user_not_found_exception_handler(
        _request: Request, _exc: UserNotFoundError
    ) -> JSONResponse:
        return error_response(
            status_code=status.HTTP_404_NOT_FOUND,
            code="USER_NOT_FOUND",
            detail="Requested user was not found.",
        )

    @app.exception_handler(UserAlreadyExistsError)
    async def user_already_exists_exception_handler(
        _request: Request, _exc: UserAlreadyExistsError
    ) -> JSONResponse:
        return error_response(
            status_code=status.HTTP_409_CONFLICT,
            code="USER_ALREADY_EXISTS",
            detail="User with given username already exists.",
        )

    @app.exception_handler(UserConcurrencyError)
    async def user_concurrency_exception_handler(
        _request: Request, _exc: UserConcurrencyError
    ) -> JSONResponse:
        return error_response(
            status_code=status.HTTP_409_CONFLICT,
            code="USER_CONCURRENT_MODIFICATION",
            detail="User was modified concurrently. Reload and retry the operation.",
        )
