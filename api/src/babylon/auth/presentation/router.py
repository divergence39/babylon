"""Router endpoints for the auth module."""

from fastapi import FastAPI, status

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
async def get_login_options(request: LoginOptionsRequest) -> LoginOptionsResponse:
    """Endpoint to retrieve login options for a user."""
    raise NotImplementedError


@app.post("/auth/login")
async def authenticate_user(request: LoginRequest) -> LoginResponse:
    """Endpoint to authenticate a user."""
    raise NotImplementedError


@app.post("/users")
async def create_user(request: RegisterUserRequest) -> RegisterUserResponse:
    """Endpoint to create a new user."""
    raise NotImplementedError


@app.put("/users/me/credentials", status_code=status.HTTP_204_NO_CONTENT)
async def rotate_credentials(request: RotateCredentialsRequest) -> None:
    """Endpoint to rotate a user's credentials."""
    raise NotImplementedError
