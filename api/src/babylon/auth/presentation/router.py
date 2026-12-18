"""Router endpoints for the auth module."""

import logging
from typing import Annotated

from fastapi import APIRouter, Depends, Response, status

from babylon.auth.application.authenticate import (
    AuthenticateUser,
    AuthenticateUserQueryDTO,
)
from babylon.auth.application.authenticate_session import AuthenticatedSessionDTO
from babylon.auth.application.delete_expired_sessions import DeleteExpiredSessions
from babylon.auth.application.get_login_options import (
    GetLoginOptions,
    GetLoginOptionsQueryDTO,
)
from babylon.auth.application.register import (
    RegisterUser,
    RegisterUserCommandDTO,
)
from babylon.auth.application.revoke_session import (
    RevokeSession,
    RevokeSessionCommandDTO,
)
from babylon.auth.application.rotate_credentials import (
    RotateCredentials,
    RotateCredentialsCommandDTO,
)
from babylon.shared.infrastructure.database.exceptions import DatabaseUnavailableError

from .dependencies import (
    get_authenticate_user_use_case,
    get_authenticated_session,
    get_delete_expired_sessions_use_case,
    get_login_options_use_case,
    get_register_user_use_case,
    get_revoke_session_use_case,
    get_rotate_credentials_use_case,
)
from .schemas import (
    LoginOptionsRequest,
    LoginOptionsResponse,
    LoginRequest,
    LoginResponse,
    RegisterUserRequest,
    RegisterUserResponse,
    RotateCredentialsRequest,
)

logger = logging.getLogger(__name__)

router = APIRouter(tags=["auth"])


@router.post("/auth/login-options")
async def get_login_options(
    request: LoginOptionsRequest,
    use_case: Annotated[GetLoginOptions, Depends(get_login_options_use_case)],
) -> LoginOptionsResponse:
    """Endpoint to retrieve login options for a user."""
    query = GetLoginOptionsQueryDTO(username_hash=request.username_hash)

    response = await use_case(query)

    return LoginOptionsResponse(
        salt=response.salt,
        kdf_memory_kb=response.kdf_memory_kb,
        kdf_iterations=response.kdf_iterations,
        kdf_parallelism=response.kdf_parallelism,
    )


@router.post("/auth/login")
async def authenticate_user(
    request: LoginRequest,
    response: Response,
    use_case: Annotated[AuthenticateUser, Depends(get_authenticate_user_use_case)],
    delete_expired_sessions: Annotated[
        DeleteExpiredSessions, Depends(get_delete_expired_sessions_use_case)
    ],
) -> LoginResponse:
    """Endpoint to authenticate a user and open a session."""
    query = AuthenticateUserQueryDTO(
        username_hash=request.username_hash,
        authentication_key=request.authentication_key,
    )
    authenticated = await use_case(query)

    # The cleanup lives here because the application layer cannot catch an
    # infrastructure error. Only an unreachable database is tolerated: the session
    # is already committed, and ADR-011 says a cleanup failure must not fail the
    # login. Any other exception is a bug and must surface.
    try:
        await delete_expired_sessions()
    except DatabaseUnavailableError as exc:
        # Only the cause type is logged: driver messages embed SQL parameters.
        logger.warning(
            "Expired sessions cleanup skipped: database unavailable (cause: %s)",
            type(exc.__cause__).__name__,
        )

    # The response carries a bearer credential: no cache or proxy may store it
    # (RFC 6749 section 5.1 requires the same of token responses).
    response.headers["Cache-Control"] = "no-store"
    return LoginResponse(session_token=authenticated.session_token)


@router.delete("/auth/session", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_session(
    session: Annotated[AuthenticatedSessionDTO, Depends(get_authenticated_session)],
    use_case: Annotated[RevokeSession, Depends(get_revoke_session_use_case)],
) -> None:
    """Endpoint to log out: revokes the session that made the request.

    The other sessions of the user stay valid.
    """
    await use_case(
        RevokeSessionCommandDTO(session_token_hash=session.session_token_hash)
    )


@router.post("/users", status_code=status.HTTP_201_CREATED)
async def create_user(
    request: RegisterUserRequest,
    use_case: Annotated[RegisterUser, Depends(get_register_user_use_case)],
) -> RegisterUserResponse:
    """Endpoint to create a new user."""
    command = RegisterUserCommandDTO(
        username_hash=request.username_hash,
        authentication_key=request.authentication_key,
        salt=request.salt,
        kdf_memory_kb=request.kdf_memory_kb,
        kdf_iterations=request.kdf_iterations,
        kdf_parallelism=request.kdf_parallelism,
    )
    response = await use_case(command)
    return RegisterUserResponse(user_id=response.user_id)


@router.put("/users/me/credentials", status_code=status.HTTP_204_NO_CONTENT)
async def rotate_credentials(
    request: RotateCredentialsRequest,
    session: Annotated[AuthenticatedSessionDTO, Depends(get_authenticated_session)],
    use_case: Annotated[RotateCredentials, Depends(get_rotate_credentials_use_case)],
) -> None:
    """Endpoint to rotate the credentials of the authenticated user.

    Every session of the user is revoked, so the client must log in again.
    """
    command = RotateCredentialsCommandDTO(
        user_id=session.user_id,
        current_authentication_key=request.current_authentication_key,
        new_salt=request.new_salt,
        new_authentication_key=request.new_authentication_key,
        new_kdf_memory_kb=request.new_kdf_memory_kb,
        new_kdf_iterations=request.new_kdf_iterations,
        new_kdf_parallelism=request.new_kdf_parallelism,
    )
    await use_case(command)
