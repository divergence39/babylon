"""Router endpoints for the auth module."""

from typing import Annotated

from fastapi import Depends, FastAPI, status

from babylon.auth.application.authenticate import (
    AuthenticateUser,
)
from babylon.auth.application.get_login_options import (
    GetLoginOptions,
)
from babylon.auth.application.register import (
    RegisterUser,
)
from babylon.auth.application.rotate_credentials import (
    RotateCredentials,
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

app = FastAPI()


@app.post("/auth/login-options")
async def get_login_options(
    request: LoginOptionsRequest,
    use_case: Annotated[GetLoginOptions, Depends(get_login_options_use_case)],
) -> LoginOptionsResponse:
    """Endpoint to retrieve login options for a user."""
    raise NotImplementedError


@app.post("/auth/login")
async def authenticate_user(
    request: LoginRequest,
    use_case: Annotated[AuthenticateUser, Depends(get_authenticate_user_use_case)],
) -> LoginResponse:
    """Endpoint to authenticate a user."""
    raise NotImplementedError


@app.post("/users")
async def create_user(
    request: RegisterUserRequest,
    use_case: Annotated[RegisterUser, Depends(get_register_user_use_case)],
) -> RegisterUserResponse:
    """Endpoint to create a new user."""
    raise NotImplementedError


@app.put("/users/me/credentials", status_code=status.HTTP_204_NO_CONTENT)
async def rotate_credentials(
    request: RotateCredentialsRequest,
    use_case: Annotated[RotateCredentials, Depends(get_rotate_credentials_use_case)],
) -> None:
    """Endpoint to rotate a user's credentials."""
    raise NotImplementedError
