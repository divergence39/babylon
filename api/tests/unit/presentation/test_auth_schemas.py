from collections.abc import Callable
from typing import Any

import pytest
from pydantic import BaseModel, ValidationError

from babylon.auth.presentation.schemas import (
    LoginOptionsRequest,
    LoginRequest,
    RegisterUserRequest,
)

_VALID_USERNAME_HASH = "MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8="
_VALID_AUTH_HASH = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$YQ"

_RequestBuilder = Callable[[str], BaseModel]


def _login_options_request(username_hash: str) -> BaseModel:
    return LoginOptionsRequest(username_hash=username_hash)


def _login_request(username_hash: str) -> BaseModel:
    return LoginRequest(username_hash=username_hash, server_auth_hash=_VALID_AUTH_HASH)


def _register_request(username_hash: str) -> BaseModel:
    payload: dict[str, Any] = {
        "username_hash": username_hash,
        "server_auth_hash": _VALID_AUTH_HASH,
        "salt": "a" * 32,
        "kdf_memory_kb": 65536,
        "kdf_iterations": 3,
        "kdf_parallelism": 4,
    }
    return RegisterUserRequest(**payload)


_REQUEST_BUILDERS = pytest.mark.parametrize(
    "build_request",
    [_login_options_request, _login_request, _register_request],
    ids=["login-options", "login", "register"],
)


class TestUsernameHashField:
    """Every request carrying a username hash documents and enforces its format."""

    @_REQUEST_BUILDERS
    def test_accepts_a_base64_sha256_digest(
        self, build_request: _RequestBuilder
    ) -> None:
        request = build_request(_VALID_USERNAME_HASH)

        assert request.model_dump()["username_hash"] == _VALID_USERNAME_HASH

    @_REQUEST_BUILDERS
    @pytest.mark.parametrize(
        "invalid_hash",
        [
            "!" * 44,  # right length, not Base64
            "a" * 44,  # Base64 alphabet but no padding
            "MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X9=",  # non-canonical Base64
        ],
    )
    def test_rejects_a_value_that_is_not_a_base64_sha256_digest(
        self, build_request: _RequestBuilder, invalid_hash: str
    ) -> None:
        with pytest.raises(ValidationError):
            build_request(invalid_hash)
