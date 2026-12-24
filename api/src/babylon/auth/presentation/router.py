"""Router endpoints for the auth module."""

from typing import Annotated

from fastapi import APIRouter, Depends, Response, status

from babylon.auth.application.authenticate_session import AuthenticatedSessionDTO
from babylon.auth.application.authenticate_user import (
    AuthenticateUser,
    AuthenticateUserCommandDTO,
)
from babylon.auth.application.exceptions import UserNotFoundError
from babylon.auth.application.get_login_options import (
    GetLoginOptions,
    GetLoginOptionsQueryDTO,
)
from babylon.auth.application.register_user import (
    RegisterUser,
    RegisterUserCommandDTO,
)
from babylon.auth.application.revoke_session import RevokeSession
from babylon.auth.application.rotate_credentials import (
    RotateCredentials,
    RotateCredentialsCommandDTO,
)
from babylon.auth.domain.exceptions import (
    InvalidCredentialsError,
    InvalidSessionError,
    UserAlreadyExistsError,
    UserConcurrencyError,
)
from babylon.shared.presentation.error_documentation import (
    REQUEST_BODY_ERROR_RESPONSES,
    domain_error_responses,
)

from .dependencies import (
    get_authenticate_user_use_case,
    get_authenticated_session,
    get_login_options_use_case,
    get_register_user_use_case,
    get_revoke_session_use_case,
    get_rotate_credentials_use_case,
)
from .error_details import AUTH_ERROR_DETAILS
from .schemas import (
    LoginOptionsRequest,
    LoginOptionsResponse,
    LoginRequest,
    LoginResponse,
    RegisterUserRequest,
    RegisterUserResponse,
    RotateCredentialsRequest,
)

router = APIRouter(tags=["auth"])


@router.post("/auth/login-options", responses=REQUEST_BODY_ERROR_RESPONSES)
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


@router.post(
    "/auth/login",
    responses=REQUEST_BODY_ERROR_RESPONSES
    | domain_error_responses(AUTH_ERROR_DETAILS, InvalidCredentialsError),
)
async def authenticate_user(
    request: LoginRequest,
    response: Response,
    use_case: Annotated[AuthenticateUser, Depends(get_authenticate_user_use_case)],
) -> LoginResponse:
    """Endpoint to authenticate a user and open a session."""
    command = AuthenticateUserCommandDTO(
        username_hash=request.username_hash,
        authentication_key=request.authentication_key,
    )
    authenticated = await use_case(command)

    # The response carries a bearer credential: no cache or proxy may store it
    # (RFC 6749 section 5.1 requires the same of token responses).
    response.headers["Cache-Control"] = "no-store"
    return LoginResponse(session_token=authenticated.session_token)


@router.delete(
    "/auth/session",
    status_code=status.HTTP_204_NO_CONTENT,
    responses=domain_error_responses(AUTH_ERROR_DETAILS, InvalidSessionError),
)
async def revoke_session(
    session: Annotated[AuthenticatedSessionDTO, Depends(get_authenticated_session)],
    use_case: Annotated[RevokeSession, Depends(get_revoke_session_use_case)],
) -> None:
    """Endpoint to log out: revokes the session that made the request.

    The other sessions of the user stay valid.
    """
    await use_case(session)


@router.post(
    "/users",
    status_code=status.HTTP_201_CREATED,
    responses=REQUEST_BODY_ERROR_RESPONSES
    | domain_error_responses(AUTH_ERROR_DETAILS, UserAlreadyExistsError),
)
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


@router.put(
    "/users/me/credentials",
    status_code=status.HTTP_204_NO_CONTENT,
    responses=REQUEST_BODY_ERROR_RESPONSES
    | domain_error_responses(
        AUTH_ERROR_DETAILS,
        InvalidSessionError,
        InvalidCredentialsError,
        UserNotFoundError,
        UserConcurrencyError,
    ),
)
async def rotate_credentials(
    request: RotateCredentialsRequest,
    session: Annotated[AuthenticatedSessionDTO, Depends(get_authenticated_session)],
    use_case: Annotated[RotateCredentials, Depends(get_rotate_credentials_use_case)],
) -> None:
    """Endpoint to rotate the credentials of the authenticated user.

    Every session of the user is revoked, so the client must log in again.
    """
    command = RotateCredentialsCommandDTO(
        current_authentication_key=request.current_authentication_key,
        new_salt=request.new_salt,
        new_authentication_key=request.new_authentication_key,
        new_kdf_memory_kb=request.new_kdf_memory_kb,
        new_kdf_iterations=request.new_kdf_iterations,
        new_kdf_parallelism=request.new_kdf_parallelism,
    )
    await use_case(session, command)
