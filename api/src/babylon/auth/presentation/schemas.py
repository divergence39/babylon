"""Pydantic I/O Schemas for the auth module."""

from typing import Annotated
from uuid import UUID

from pydantic import BaseModel, Field

from babylon.auth.domain.value_objects.kdf_configuration import (
    _MAX_ITERATIONS,
    _MAX_MEMORY_KB,
    _MAX_PARALLELISM,
    _MIN_ITERATIONS,
    _MIN_MEMORY_KB,
    _MIN_PARALLELISM,
)
from babylon.auth.domain.value_objects.master_password_salt import (
    _BASE64_PATTERN,
    _MIN_SALT_LENGTH,
)
from babylon.auth.domain.value_objects.server_auth_hash import _ARGON2ID_PATTERN
from babylon.auth.domain.value_objects.username import _HASHED_USERNAME_LENGTH


class LoginOptionsRequest(BaseModel):
    """Request schema for retrieving login options for a user."""

    username_hash: Annotated[
        str,
        Field(
            description="User hash for identification",
            min_length=_HASHED_USERNAME_LENGTH,
            max_length=_HASHED_USERNAME_LENGTH,
        ),
    ]


class LoginOptionsResponse(BaseModel):
    """Response schema for retrieving login options for a user."""

    salt: Annotated[str, Field(description="Salt to use for the KDF generation")]
    kdf_memory_kb: Annotated[int, Field(description="Memory cost for the KDF")]
    kdf_iterations: Annotated[
        int, Field(description="Time cost for the KDF (number of iterations)")
    ]
    kdf_parallelism: Annotated[int, Field(description="Parallelism level for the KDF")]


class RegisterUserRequest(BaseModel):
    """Request schema for registering a user."""

    username_hash: Annotated[
        str,
        Field(
            description="User hash used for identification",
            min_length=_HASHED_USERNAME_LENGTH,
            max_length=_HASHED_USERNAME_LENGTH,
        ),
    ]
    server_auth_hash: Annotated[
        str,
        Field(
            description="Server stored hash (used for authentication)",
            pattern=_ARGON2ID_PATTERN,
        ),
    ]
    salt: Annotated[
        str,
        Field(
            description="Salt used for the authentication KDF",
            min_length=_MIN_SALT_LENGTH,
            pattern=_BASE64_PATTERN,
        ),
    ]
    kdf_memory_kb: Annotated[
        int,
        Field(
            description="Memory cost for the KDF", ge=_MIN_MEMORY_KB, le=_MAX_MEMORY_KB
        ),
    ]
    kdf_iterations: Annotated[
        int,
        Field(
            description="Time cost for the KDF (number of iterations)",
            ge=_MIN_ITERATIONS,
            le=_MAX_ITERATIONS,
        ),
    ]
    kdf_parallelism: Annotated[
        int,
        Field(
            description="Parallelism level for the KDF",
            ge=_MIN_PARALLELISM,
            le=_MAX_PARALLELISM,
        ),
    ]


class RegisterUserResponse(BaseModel):
    """Response schema for registering a user."""

    user_id: Annotated[
        UUID, Field(description="Unique identifier for the newly registered user")
    ]


class RotateCredentialsRequest(BaseModel):
    """Request schema for credential rotations."""

    user_id: Annotated[UUID, Field(description="Unique identifier for the user.")]

    current_server_auth_hash: Annotated[
        str,
        Field(
            description="Current server authentication hash (used for authentication)",
            pattern=_ARGON2ID_PATTERN,
        ),
    ]
    new_server_auth_hash: Annotated[
        str,
        Field(
            description="New server stored hash (used for authentication)",
            pattern=_ARGON2ID_PATTERN,
        ),
    ]
    new_salt: Annotated[
        str,
        Field(
            description="New salt used for the authentication KDF",
            min_length=_MIN_SALT_LENGTH,
            pattern=_BASE64_PATTERN,
        ),
    ]
    new_kdf_memory_kb: Annotated[
        int,
        Field(
            description="New memory cost for the KDF",
            ge=_MIN_MEMORY_KB,
            le=_MAX_MEMORY_KB,
        ),
    ]
    new_kdf_iterations: Annotated[
        int,
        Field(
            description="New time cost for the KDF (number of iterations)",
            ge=_MIN_ITERATIONS,
            le=_MAX_ITERATIONS,
        ),
    ]
    new_kdf_parallelism: Annotated[
        int,
        Field(
            description="New parallelism level for the KDF",
            ge=_MIN_PARALLELISM,
            le=_MAX_PARALLELISM,
        ),
    ]


class LoginRequest(BaseModel):
    """Request schema for user login."""

    username_hash: Annotated[
        str,
        Field(
            description="User hash used for identification",
            min_length=_HASHED_USERNAME_LENGTH,
            max_length=_HASHED_USERNAME_LENGTH,
        ),
    ]
    server_auth_hash: Annotated[
        str,
        Field(
            description="Server stored hash (used for authentication)",
            pattern=_ARGON2ID_PATTERN,
        ),
    ]


class LoginResponse(BaseModel):
    """Response schema for user login."""

    user_id: Annotated[
        UUID, Field(description="Unique identifier for the authenticated user")
    ]
