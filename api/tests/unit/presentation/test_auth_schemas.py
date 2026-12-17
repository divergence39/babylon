import base64
from collections.abc import Callable
from typing import Any, NamedTuple
from uuid import uuid4

import pytest
from pydantic import BaseModel, ValidationError

from babylon.auth.domain.value_objects.master_password_salt import MAX_SALT_LENGTH
from babylon.auth.presentation.schemas import (
    LoginOptionsRequest,
    LoginRequest,
    RegisterUserRequest,
    RotateCredentialsRequest,
)

_VALID_USERNAME_HASH = "MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8="
_VALID_AUTHENTICATION_KEY = base64.b64encode(bytes(range(32))).decode()

_RequestBuilder = Callable[[str], BaseModel]


def _login_options_request(username_hash: str) -> BaseModel:
    return LoginOptionsRequest(username_hash=username_hash)


def _login_request(username_hash: str) -> BaseModel:
    return LoginRequest(
        username_hash=username_hash, authentication_key=_VALID_AUTHENTICATION_KEY
    )


def _register_request(username_hash: str) -> BaseModel:
    payload: dict[str, Any] = {
        "username_hash": username_hash,
        "authentication_key": _VALID_AUTHENTICATION_KEY,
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

    @_REQUEST_BUILDERS
    def test_request_repr_does_not_reveal_the_username_hash(
        self, build_request: _RequestBuilder
    ) -> None:
        assert _VALID_USERNAME_HASH not in repr(build_request(_VALID_USERNAME_HASH))


class _LengthBoundary(NamedTuple):
    longest: str
    oversized: str


_SALT_BOUNDARY = _LengthBoundary(
    longest="a" * MAX_SALT_LENGTH,
    oversized="a" * (MAX_SALT_LENGTH + 4),  # still valid Base64
)

_VALID_PAYLOADS: dict[type[BaseModel], dict[str, Any]] = {
    LoginRequest: {
        "username_hash": _VALID_USERNAME_HASH,
        "authentication_key": _VALID_AUTHENTICATION_KEY,
    },
    RegisterUserRequest: {
        "username_hash": _VALID_USERNAME_HASH,
        "authentication_key": _VALID_AUTHENTICATION_KEY,
        "salt": "a" * 32,
        "kdf_memory_kb": 65536,
        "kdf_iterations": 3,
        "kdf_parallelism": 4,
    },
    RotateCredentialsRequest: {
        "user_id": str(uuid4()),
        "current_authentication_key": _VALID_AUTHENTICATION_KEY,
        "new_authentication_key": _VALID_AUTHENTICATION_KEY,
        "new_salt": "a" * 32,
        "new_kdf_memory_kb": 65536,
        "new_kdf_iterations": 3,
        "new_kdf_parallelism": 4,
    },
}

_BOUNDED_FIELDS = pytest.mark.parametrize(
    ("model", "field", "boundary"),
    [
        (RegisterUserRequest, "salt", _SALT_BOUNDARY),
        (RotateCredentialsRequest, "new_salt", _SALT_BOUNDARY),
    ],
)


class TestCredentialFieldLengths:
    """Oversized credentials are rejected by the schema, before any use case runs.

    The value objects enforce the same limits and map to the same 422, so only
    these tests notice if a limit goes missing from a request schema.
    """

    @_BOUNDED_FIELDS
    def test_accepts_a_value_of_the_maximum_length(
        self, model: type[BaseModel], field: str, boundary: _LengthBoundary
    ) -> None:
        payload = {**_VALID_PAYLOADS[model], field: boundary.longest}

        assert getattr(model.model_validate(payload), field) == boundary.longest

    @_BOUNDED_FIELDS
    def test_rejects_a_well_formed_value_above_the_maximum_length(
        self, model: type[BaseModel], field: str, boundary: _LengthBoundary
    ) -> None:
        with pytest.raises(ValidationError):
            model.model_validate({**_VALID_PAYLOADS[model], field: boundary.oversized})


_AUTHENTICATION_KEY_FIELDS = pytest.mark.parametrize(
    ("model", "field"),
    [
        (LoginRequest, "authentication_key"),
        (RegisterUserRequest, "authentication_key"),
        (RotateCredentialsRequest, "current_authentication_key"),
        (RotateCredentialsRequest, "new_authentication_key"),
    ],
)


class TestAuthenticationKeyFields:
    """Every request carrying an Authentication Key documents and enforces it."""

    @_AUTHENTICATION_KEY_FIELDS
    def test_accepts_the_canonical_base64_encoding_of_32_bytes(
        self, model: type[BaseModel], field: str
    ) -> None:
        payload = {**_VALID_PAYLOADS[model], field: _VALID_AUTHENTICATION_KEY}

        assert getattr(model.model_validate(payload), field) == (
            _VALID_AUTHENTICATION_KEY
        )

    @_AUTHENTICATION_KEY_FIELDS
    @pytest.mark.parametrize(
        "invalid_key",
        [
            "",
            "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$YQ",  # pre-ADR-010 format
            _VALID_AUTHENTICATION_KEY + "AAAA",  # Base64, but of 35 bytes
            chr(0x0660) * 42 + "A=",  # Unicode digits, matched by `\w` and `\d`
            # The same 32 bytes as the valid key, in a non-canonical encoding.
            _VALID_AUTHENTICATION_KEY[:-2] + "9=",
        ],
    )
    def test_rejects_a_value_that_is_not_a_canonical_32_byte_key(
        self, model: type[BaseModel], field: str, invalid_key: str
    ) -> None:
        with pytest.raises(ValidationError):
            model.model_validate({**_VALID_PAYLOADS[model], field: invalid_key})

    @_AUTHENTICATION_KEY_FIELDS
    def test_request_repr_does_not_reveal_the_key(
        self, model: type[BaseModel], field: str
    ) -> None:
        payload = {**_VALID_PAYLOADS[model], field: _VALID_AUTHENTICATION_KEY}

        assert _VALID_AUTHENTICATION_KEY not in repr(model.model_validate(payload))
