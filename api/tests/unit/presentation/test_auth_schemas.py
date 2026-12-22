import base64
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

USERNAME_HASH = "MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8="
AUTHENTICATION_KEY = base64.b64encode(bytes(range(32))).decode()
NEW_AUTHENTICATION_KEY = base64.b64encode(bytes(range(96, 128))).decode()
SALT = base64.b64encode(bytes(range(32, 64))).decode()
SESSION_TOKEN = base64.b64encode(bytes(range(64, 96))).decode()

# The Base64 fields of a request have different values, so one found where it should
# not be tells which field it comes from.
VALID_PAYLOADS: dict[type[BaseModel], dict[str, Any]] = {
    LoginOptionsRequest: {"username_hash": USERNAME_HASH},
    LoginRequest: {
        "username_hash": USERNAME_HASH,
        "authentication_key": AUTHENTICATION_KEY,
    },
    RegisterUserRequest: {
        "username_hash": USERNAME_HASH,
        "authentication_key": AUTHENTICATION_KEY,
        "salt": SALT,
        "kdf_memory_kb": 65_536,
        "kdf_iterations": 3,
        "kdf_parallelism": 4,
    },
    RotateCredentialsRequest: {
        "current_authentication_key": AUTHENTICATION_KEY,
        "new_authentication_key": NEW_AUTHENTICATION_KEY,
        "new_salt": SALT,
        "new_kdf_memory_kb": 65_536,
        "new_kdf_iterations": 3,
        "new_kdf_parallelism": 4,
    },
}

USERNAME_HASH_FIELDS = [
    pytest.param(LoginOptionsRequest, "username_hash", id="login-options-username"),
    pytest.param(LoginRequest, "username_hash", id="login-username"),
    pytest.param(RegisterUserRequest, "username_hash", id="register-username"),
]
AUTHENTICATION_KEY_FIELDS = [
    pytest.param(LoginRequest, "authentication_key", id="login-key"),
    pytest.param(RegisterUserRequest, "authentication_key", id="register-key"),
    pytest.param(
        RotateCredentialsRequest,
        "current_authentication_key",
        id="rotation-current-key",
    ),
    pytest.param(
        RotateCredentialsRequest, "new_authentication_key", id="rotation-new-key"
    ),
]
SALT_FIELDS = [
    pytest.param(RegisterUserRequest, "salt", id="register-salt"),
    pytest.param(RotateCredentialsRequest, "new_salt", id="rotation-salt"),
]


class TestUsernameHashFields:
    @pytest.mark.parametrize(("model", "field"), USERNAME_HASH_FIELDS)
    def test_the_canonical_encoding_of_32_bytes_is_accepted(
        self, model: type[BaseModel], field: str
    ) -> None:
        request = model.model_validate(VALID_PAYLOADS[model])

        assert getattr(request, field) == VALID_PAYLOADS[model][field]

    @pytest.mark.parametrize(
        "invalid_value",
        [
            pytest.param("!" * 44, id="not-base64"),
            pytest.param("a" * 44, id="no-padding"),
            pytest.param(USERNAME_HASH[:-2] + "9=", id="non-canonical"),
        ],
    )
    @pytest.mark.parametrize(("model", "field"), USERNAME_HASH_FIELDS)
    def test_any_other_value_is_rejected(
        self, model: type[BaseModel], field: str, invalid_value: str
    ) -> None:
        with pytest.raises(ValidationError):
            model.model_validate({**VALID_PAYLOADS[model], field: invalid_value})


class TestSaltFields:
    @pytest.mark.parametrize(("model", "field"), SALT_FIELDS)
    def test_the_canonical_encoding_of_32_bytes_is_accepted(
        self, model: type[BaseModel], field: str
    ) -> None:
        request = model.model_validate(VALID_PAYLOADS[model])

        assert getattr(request, field) == VALID_PAYLOADS[model][field]

    @pytest.mark.parametrize(
        "invalid_value",
        [
            pytest.param("", id="empty"),
            pytest.param(SALT[:-1], id="43-characters"),
            pytest.param(SALT + "A", id="45-characters"),
            pytest.param("a" * 10_000, id="oversized"),
            pytest.param(base64.b64encode(bytes(31)).decode(), id="31-bytes"),
            pytest.param(base64.b64encode(bytes(33)).decode(), id="33-bytes"),
            pytest.param("!" * 44, id="not-base64"),
            # Matched by `\w` and `\d`.
            pytest.param(chr(0x0660) * 42 + "A=", id="unicode-digits"),
            pytest.param(SALT[:-2] + "9=", id="non-canonical"),
        ],
    )
    @pytest.mark.parametrize(("model", "field"), SALT_FIELDS)
    def test_any_other_value_is_rejected(
        self, model: type[BaseModel], field: str, invalid_value: str
    ) -> None:
        with pytest.raises(ValidationError):
            model.model_validate({**VALID_PAYLOADS[model], field: invalid_value})


class TestAuthenticationKeyFields:
    @pytest.mark.parametrize(("model", "field"), AUTHENTICATION_KEY_FIELDS)
    def test_the_canonical_encoding_of_32_bytes_is_accepted(
        self, model: type[BaseModel], field: str
    ) -> None:
        request = model.model_validate(VALID_PAYLOADS[model])

        assert getattr(request, field) == VALID_PAYLOADS[model][field]

    @pytest.mark.parametrize(
        "invalid_value",
        [
            pytest.param("", id="empty"),
            pytest.param(
                "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$YQ",
                id="format-before-adr-010",
            ),
            pytest.param(AUTHENTICATION_KEY + "AAAA", id="35-bytes"),
            # Matched by `\w` and `\d`.
            pytest.param(chr(0x0660) * 42 + "A=", id="unicode-digits"),
            pytest.param(AUTHENTICATION_KEY[:-2] + "9=", id="non-canonical"),
        ],
    )
    @pytest.mark.parametrize(("model", "field"), AUTHENTICATION_KEY_FIELDS)
    def test_any_other_value_is_rejected(
        self, model: type[BaseModel], field: str, invalid_value: str
    ) -> None:
        with pytest.raises(ValidationError):
            model.model_validate({**VALID_PAYLOADS[model], field: invalid_value})


class TestConfidentiality:
    """A schema may end up in a log or in a traceback through its repr."""

    @pytest.mark.parametrize(
        ("model", "field"), [*USERNAME_HASH_FIELDS, *AUTHENTICATION_KEY_FIELDS]
    )
    def test_the_repr_of_a_request_does_not_show_a_confidential_field(
        self, model: type[BaseModel], field: str
    ) -> None:
        request = model.model_validate(VALID_PAYLOADS[model])

        assert VALID_PAYLOADS[model][field] not in repr(request)

    def test_the_repr_of_the_login_response_does_not_show_the_session_token(
        self,
    ) -> None:
        response = LoginResponse(session_token=SESSION_TOKEN)

        assert SESSION_TOKEN not in repr(response)
