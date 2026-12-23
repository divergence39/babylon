"""Requests of the authentication API, and the values the tests send in them."""

import base64
from collections.abc import Awaitable, Callable
from typing import Any

import pytest
from httpx import AsyncClient, Response

from tests.integration.factories import (
    DEFAULT_AUTHENTICATION_KEY,
    NEW_AUTHENTICATION_KEY,
    NEW_SALT,
)

UNKNOWN_USERNAME_HASH = "a" * 42 + "A="
# Sent by the user that a test registers through the API.
NEW_USERNAME_HASH = "c" * 42 + "A="
OTHER_AUTHENTICATION_KEY = base64.b64encode(b"O" * 32).decode()
# The same 32 bytes as DEFAULT_AUTHENTICATION_KEY, with the unused bits of the
# last Base64 character set: well-formed but not canonical.
NON_CANONICAL_AUTHENTICATION_KEY = DEFAULT_AUTHENTICATION_KEY[:-2] + "t="
OVERSIZED_AUTHENTICATION_KEY = "A" * 10_000
VALID_SALT = base64.b64encode(b"a" * 32).decode()
# Valid Base64, but of 7,500 bytes instead of 32.
OVERSIZED_SALT = "a" * 10_000
# Canonical, but no test ever stores a session under it.
UNSTORED_SESSION_TOKEN = base64.b64encode(b"u" * 32).decode()
# Well-formed Base64 of 32 bytes whose last character has the unused bits set.
NON_CANONICAL_SESSION_TOKEN = "A" * 42 + "B="


# The KDF parameters differ from the defaults, so an endpoint that used those instead
# of the client's would be noticed.
def valid_register_payload(**overrides: Any) -> dict[str, Any]:
    return {
        "username_hash": NEW_USERNAME_HASH,
        "authentication_key": DEFAULT_AUTHENTICATION_KEY,
        "salt": VALID_SALT,
        "kdf_memory_kb": 131072,
        "kdf_iterations": 10,
        "kdf_parallelism": 8,
        **overrides,
    }


def valid_rotate_payload(**overrides: Any) -> dict[str, Any]:
    return {
        "current_authentication_key": DEFAULT_AUTHENTICATION_KEY,
        "new_authentication_key": NEW_AUTHENTICATION_KEY,
        "new_salt": NEW_SALT,
        "new_kdf_memory_kb": 131072,
        "new_kdf_iterations": 10,
        "new_kdf_parallelism": 8,
        **overrides,
    }


async def post_login_options(client: AsyncClient, username_hash: str) -> Response:
    return await client.post(
        "/auth/login-options", json={"username_hash": username_hash}
    )


async def post_login(
    client: AsyncClient, username_hash: str, authentication_key: str
) -> Response:
    return await client.post(
        "/auth/login",
        json={
            "username_hash": username_hash,
            "authentication_key": authentication_key,
        },
    )


async def put_rotation(
    client: AsyncClient, headers: dict[str, str], **overrides: Any
) -> Response:
    return await client.put(
        "/users/me/credentials",
        json=valid_rotate_payload(**overrides),
        headers=headers,
    )


async def delete_session(client: AsyncClient, headers: dict[str, str]) -> Response:
    return await client.delete("/auth/session", headers=headers)


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


EVERY_ENDPOINT = [
    pytest.param(
        "POST",
        "/auth/login-options",
        {"username_hash": UNKNOWN_USERNAME_HASH},
        id="login-options",
    ),
    pytest.param(
        "POST",
        "/auth/login",
        {
            "username_hash": UNKNOWN_USERNAME_HASH,
            "authentication_key": DEFAULT_AUTHENTICATION_KEY,
        },
        id="login",
    ),
    pytest.param("POST", "/users", valid_register_payload(), id="registration"),
    pytest.param("PUT", "/users/me/credentials", valid_rotate_payload(), id="rotation"),
    pytest.param("DELETE", "/auth/session", None, id="logout"),
]

# The endpoints that require a session: they must all reject a bad one alike.
SessionEndpoint = Callable[[AsyncClient, dict[str, str]], Awaitable[Response]]
SESSION_ENDPOINTS = [
    pytest.param(put_rotation, id="rotation"),
    pytest.param(delete_session, id="logout"),
]
