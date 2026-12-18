import base64
from collections.abc import Callable
from typing import Any

import pytest
from pydantic import BaseModel, ValidationError

from babylon.auth.presentation.schemas import (
    LoginOptionsRequest,
    LoginRequest,
    LoginResponse,
    RegisterUserRequest,
    RotateCredentialsRequest,
)

_VALID_USERNAME_HASH = "MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8="
_VALID_AUTHENTICATION_KEY = base64.b64encode(bytes(range(32))).decode()
_VALID_SALT = base64.b64encode(bytes(range(32, 64))).decode()
_VALID_SESSION_TOKEN = base64.b64encode(bytes(range(64, 96))).decode()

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
        "salt": _VALID_SALT,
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


_VALID_PAYLOADS: dict[type[BaseModel], dict[str, Any]] = {
    LoginRequest: {
        "username_hash": _VALID_USERNAME_HASH,
        "authentication_key": _VALID_AUTHENTICATION_KEY,
    },
    RegisterUserRequest: {
        "username_hash": _VALID_USERNAME_HASH,
        "authentication_key": _VALID_AUTHENTICATION_KEY,
        "salt": _VALID_SALT,
        "kdf_memory_kb": 65536,
        "kdf_iterations": 3,
        "kdf_parallelism": 4,
    },
    RotateCredentialsRequest: {
        "current_authentication_key": _VALID_AUTHENTICATION_KEY,
        "new_authentication_key": _VALID_AUTHENTICATION_KEY,
        "new_salt": _VALID_SALT,
        "new_kdf_memory_kb": 65536,
        "new_kdf_iterations": 3,
        "new_kdf_parallelism": 4,
    },
}

_SALT_FIELDS = pytest.mark.parametrize(
    ("model", "field"),
    [
        (RegisterUserRequest, "salt"),
        (RotateCredentialsRequest, "new_salt"),
    ],
)


class TestSaltFields:
    """Registration and rotation accept only the canonical encoding of 32 bytes."""

    @_SALT_FIELDS
    def test_accepts_the_canonical_base64_encoding_of_32_bytes(
        self, model: type[BaseModel], field: str
    ) -> None:
        payload = {**_VALID_PAYLOADS[model], field: _VALID_SALT}

        assert getattr(model.model_validate(payload), field) == _VALID_SALT

    @_SALT_FIELDS
    @pytest.mark.parametrize(
        "invalid_salt",
        [
            "",
            _VALID_SALT[:-1],  # 43 characters
            _VALID_SALT + "A",  # 45 characters
            "a" * 10_000,  # oversized, well-formed Base64 alphabet
            base64.b64encode(bytes(31)).decode(),  # valid Base64 of 31 bytes
            base64.b64encode(bytes(33)).decode(),  # valid Base64 of 33 bytes
            "!" * 44,  # right length, not Base64
            chr(0x0660) * 42 + "A=",  # Unicode digits, matched by `\w` and `\d`
            # The same 32 bytes as the valid salt, in a non-canonical encoding.
            _VALID_SALT[:-2] + "9=",
        ],
    )
    def test_rejects_a_value_that_is_not_a_canonical_32_byte_salt(
        self, model: type[BaseModel], field: str, invalid_salt: str
    ) -> None:
        with pytest.raises(ValidationError):
            model.model_validate({**_VALID_PAYLOADS[model], field: invalid_salt})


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


class TestLoginResponse:
    """The login response carries only the session token, a bearer credential."""

    def test_carries_only_the_session_token(self) -> None:
        response = LoginResponse(session_token=_VALID_SESSION_TOKEN)

        assert response.model_dump() == {"session_token": _VALID_SESSION_TOKEN}

    def test_response_repr_does_not_reveal_the_session_token(self) -> None:
        response = LoginResponse(session_token=_VALID_SESSION_TOKEN)

        assert _VALID_SESSION_TOKEN not in repr(response)


class TestRotateCredentialsRequest:
    """The user comes from the session: the body has no way to name one."""

    def test_it_has_no_user_id_field(self) -> None:
        assert "user_id" not in RotateCredentialsRequest.model_fields

    def test_a_user_id_in_the_payload_is_not_retained(self) -> None:
        payload = {**_VALID_PAYLOADS[RotateCredentialsRequest], "user_id": "someone"}

        request = RotateCredentialsRequest.model_validate(payload)

        assert "user_id" not in request.model_dump()
