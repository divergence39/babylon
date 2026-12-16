"""Router endpoints for the auth module."""

from typing import Annotated

from fastapi import APIRouter, Depends, status

from babylon.auth.application.authenticate import (
    AuthenticateUser,
    AuthenticateUserQueryDTO,
)
from babylon.auth.application.get_login_options import (
    GetLoginOptions,
    GetLoginOptionsQueryDTO,
)
from babylon.auth.application.register import (
    RegisterUser,
    RegisterUserCommandDTO,
)
from babylon.auth.application.rotate_credentials import (
    RotateCredentials,
    RotateCredentialsCommandDTO,
)

from .dependencies import (
    get_authenticate_user_use_case,
    get_login_options_use_case,
    get_register_user_use_case,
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
    use_case: Annotated[AuthenticateUser, Depends(get_authenticate_user_use_case)],
) -> LoginResponse:
    """Endpoint to authenticate a user."""
    query = AuthenticateUserQueryDTO(
        username_hash=request.username_hash,
        authentication_key=request.authentication_key,
    )
    response = await use_case(query)
    return LoginResponse(user_id=response.user_id)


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
    use_case: Annotated[RotateCredentials, Depends(get_rotate_credentials_use_case)],
) -> None:
    """Endpoint to rotate a user's credentials."""
    command = RotateCredentialsCommandDTO(
        user_id=request.user_id,
        current_authentication_key=request.current_authentication_key,
        new_salt=request.new_salt,
        new_authentication_key=request.new_authentication_key,
        new_kdf_memory_kb=request.new_kdf_memory_kb,
        new_kdf_iterations=request.new_kdf_iterations,
        new_kdf_parallelism=request.new_kdf_parallelism,
    )
    await use_case(command)
