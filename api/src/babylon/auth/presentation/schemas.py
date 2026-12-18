"""Pydantic I/O Schemas for the auth module."""

from typing import Annotated
from uuid import UUID

from pydantic import BaseModel, Field

from babylon.auth.domain.value_objects.canonical_base64 import (
    BASE64_32_BYTES_LENGTH,
    CANONICAL_BASE64_32_BYTES_PATTERN,
)
from babylon.auth.domain.value_objects.kdf_configuration import (
    MAX_ITERATIONS,
    MAX_MEMORY_KB,
    MAX_PARALLELISM,
    MIN_ITERATIONS,
    MIN_MEMORY_KB,
    MIN_PARALLELISM,
)


class LoginOptionsRequest(BaseModel):
    """Request schema for retrieving login options for a user."""

    username_hash: Annotated[
        str,
        Field(
            description="User hash for identification",
            min_length=BASE64_32_BYTES_LENGTH,
            max_length=BASE64_32_BYTES_LENGTH,
            pattern=CANONICAL_BASE64_32_BYTES_PATTERN,
            repr=False,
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
            min_length=BASE64_32_BYTES_LENGTH,
            max_length=BASE64_32_BYTES_LENGTH,
            pattern=CANONICAL_BASE64_32_BYTES_PATTERN,
            repr=False,
        ),
    ]
    authentication_key: Annotated[
        str,
        Field(
            description="Authentication Key derived on the client (32 bytes, Base64)",
            min_length=BASE64_32_BYTES_LENGTH,
            max_length=BASE64_32_BYTES_LENGTH,
            pattern=CANONICAL_BASE64_32_BYTES_PATTERN,
            repr=False,
        ),
    ]
    salt: Annotated[
        str,
        Field(
            description="Salt used for the authentication KDF (32 bytes, Base64)",
            min_length=BASE64_32_BYTES_LENGTH,
            max_length=BASE64_32_BYTES_LENGTH,
            pattern=CANONICAL_BASE64_32_BYTES_PATTERN,
        ),
    ]
    kdf_memory_kb: Annotated[
        int,
        Field(
            description="Memory cost for the KDF", ge=MIN_MEMORY_KB, le=MAX_MEMORY_KB
        ),
    ]
    kdf_iterations: Annotated[
        int,
        Field(
            description="Time cost for the KDF (number of iterations)",
            ge=MIN_ITERATIONS,
            le=MAX_ITERATIONS,
        ),
    ]
    kdf_parallelism: Annotated[
        int,
        Field(
            description="Parallelism level for the KDF",
            ge=MIN_PARALLELISM,
            le=MAX_PARALLELISM,
        ),
    ]


class RegisterUserResponse(BaseModel):
    """Response schema for registering a user."""

    user_id: Annotated[
        UUID, Field(description="Unique identifier for the newly registered user")
    ]


class RotateCredentialsRequest(BaseModel):
    """Request schema for credential rotations.

    The user is the owner of the session that authenticates the request, so the
    body carries no user identifier.
    """

    current_authentication_key: Annotated[
        str,
        Field(
            description="Current Authentication Key (32 bytes, Base64)",
            min_length=BASE64_32_BYTES_LENGTH,
            max_length=BASE64_32_BYTES_LENGTH,
            pattern=CANONICAL_BASE64_32_BYTES_PATTERN,
            repr=False,
        ),
    ]
    new_authentication_key: Annotated[
        str,
        Field(
            description="New Authentication Key (32 bytes, Base64)",
            min_length=BASE64_32_BYTES_LENGTH,
            max_length=BASE64_32_BYTES_LENGTH,
            pattern=CANONICAL_BASE64_32_BYTES_PATTERN,
            repr=False,
        ),
    ]
    new_salt: Annotated[
        str,
        Field(
            description="New salt used for the authentication KDF (32 bytes, Base64)",
            min_length=BASE64_32_BYTES_LENGTH,
            max_length=BASE64_32_BYTES_LENGTH,
            pattern=CANONICAL_BASE64_32_BYTES_PATTERN,
        ),
    ]
    new_kdf_memory_kb: Annotated[
        int,
        Field(
            description="New memory cost for the KDF",
            ge=MIN_MEMORY_KB,
            le=MAX_MEMORY_KB,
        ),
    ]
    new_kdf_iterations: Annotated[
        int,
        Field(
            description="New time cost for the KDF (number of iterations)",
            ge=MIN_ITERATIONS,
            le=MAX_ITERATIONS,
        ),
    ]
    new_kdf_parallelism: Annotated[
        int,
        Field(
            description="New parallelism level for the KDF",
            ge=MIN_PARALLELISM,
            le=MAX_PARALLELISM,
        ),
    ]


class LoginRequest(BaseModel):
    """Request schema for user login."""

    username_hash: Annotated[
        str,
        Field(
            description="User hash used for identification",
            min_length=BASE64_32_BYTES_LENGTH,
            max_length=BASE64_32_BYTES_LENGTH,
            pattern=CANONICAL_BASE64_32_BYTES_PATTERN,
            repr=False,
        ),
    ]
    authentication_key: Annotated[
        str,
        Field(
            description="Authentication Key derived on the client (32 bytes, Base64)",
            min_length=BASE64_32_BYTES_LENGTH,
            max_length=BASE64_32_BYTES_LENGTH,
            pattern=CANONICAL_BASE64_32_BYTES_PATTERN,
            repr=False,
        ),
    ]


class LoginResponse(BaseModel):
    """Response schema for user login."""

    session_token: Annotated[
        str,
        Field(
            description="Opaque bearer token that authenticates the following requests",
            repr=False,
        ),
    ]
