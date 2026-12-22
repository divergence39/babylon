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
from tests.unit.base64_cases import (
    ARGON2ID_PHC_STRING,
    CANONICAL_BASE64_CASES,
    MALFORMED_BASE64_CASES,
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
BASE64_FIELDS = [*USERNAME_HASH_FIELDS, *AUTHENTICATION_KEY_FIELDS, *SALT_FIELDS]

# Written out from section 4.2 of docs/cryptographic-specification.md: importing
# the constants the schemas use would compare them with themselves.
KDF_MINIMUMS = [
    pytest.param(RegisterUserRequest, "kdf_memory_kb", 65_536, id="register-memory"),
    pytest.param(RegisterUserRequest, "kdf_iterations", 3, id="register-iterations"),
    pytest.param(RegisterUserRequest, "kdf_parallelism", 1, id="register-parallelism"),
    pytest.param(
        RotateCredentialsRequest, "new_kdf_memory_kb", 65_536, id="rotation-memory"
    ),
    pytest.param(
        RotateCredentialsRequest, "new_kdf_iterations", 3, id="rotation-iterations"
    ),
    pytest.param(
        RotateCredentialsRequest, "new_kdf_parallelism", 1, id="rotation-parallelism"
    ),
]
KDF_MAXIMUMS = [
    pytest.param(RegisterUserRequest, "kdf_memory_kb", 1_048_576, id="register-memory"),
    pytest.param(RegisterUserRequest, "kdf_iterations", 10, id="register-iterations"),
    pytest.param(RegisterUserRequest, "kdf_parallelism", 16, id="register-parallelism"),
    pytest.param(
        RotateCredentialsRequest, "new_kdf_memory_kb", 1_048_576, id="rotation-memory"
    ),
    pytest.param(
        RotateCredentialsRequest, "new_kdf_iterations", 10, id="rotation-iterations"
    ),
    pytest.param(
        RotateCredentialsRequest, "new_kdf_parallelism", 16, id="rotation-parallelism"
    ),
]


class TestBase64Fields:
    @pytest.mark.parametrize("canonical_value", CANONICAL_BASE64_CASES)
    @pytest.mark.parametrize(("model", "field"), BASE64_FIELDS)
    def test_the_canonical_encoding_of_32_bytes_is_accepted(
        self, model: type[BaseModel], field: str, canonical_value: str
    ) -> None:
        payload = {**VALID_PAYLOADS[model], field: canonical_value}

        assert getattr(model.model_validate(payload), field) == canonical_value

    @pytest.mark.parametrize("malformed_value", MALFORMED_BASE64_CASES)
    @pytest.mark.parametrize(("model", "field"), BASE64_FIELDS)
    def test_any_other_text_is_an_error_on_its_field(
        self, model: type[BaseModel], field: str, malformed_value: str
    ) -> None:
        payload = {**VALID_PAYLOADS[model], field: malformed_value}

        with pytest.raises(ValidationError) as error_info:
            model.model_validate(payload)

        assert [error["loc"] for error in error_info.value.errors()] == [(field,)]

    @pytest.mark.parametrize(
        "not_a_string", [pytest.param(None, id="null"), pytest.param(1, id="number")]
    )
    @pytest.mark.parametrize(("model", "field"), BASE64_FIELDS)
    def test_a_value_that_is_not_a_string_is_an_error_on_its_field(
        self, model: type[BaseModel], field: str, not_a_string: object
    ) -> None:
        payload = {**VALID_PAYLOADS[model], field: not_a_string}

        with pytest.raises(ValidationError) as error_info:
            model.model_validate(payload)

        assert [error["loc"] for error in error_info.value.errors()] == [(field,)]

    @pytest.mark.parametrize(("model", "field"), AUTHENTICATION_KEY_FIELDS)
    def test_the_argon2id_string_clients_used_to_send_is_an_error_on_its_field(
        self, model: type[BaseModel], field: str
    ) -> None:
        payload = {**VALID_PAYLOADS[model], field: ARGON2ID_PHC_STRING}

        with pytest.raises(ValidationError) as error_info:
            model.model_validate(payload)

        assert [error["loc"] for error in error_info.value.errors()] == [(field,)]


class TestKdfFields:
    @pytest.mark.parametrize(("model", "field", "minimum"), KDF_MINIMUMS)
    def test_a_parameter_at_its_minimum_is_accepted(
        self, model: type[BaseModel], field: str, minimum: int
    ) -> None:
        payload = {**VALID_PAYLOADS[model], field: minimum}

        assert getattr(model.model_validate(payload), field) == minimum

    @pytest.mark.parametrize(("model", "field", "minimum"), KDF_MINIMUMS)
    def test_a_parameter_below_its_minimum_is_an_error_on_its_field(
        self, model: type[BaseModel], field: str, minimum: int
    ) -> None:
        payload = {**VALID_PAYLOADS[model], field: minimum - 1}

        with pytest.raises(ValidationError) as error_info:
            model.model_validate(payload)

        assert [error["loc"] for error in error_info.value.errors()] == [(field,)]

    @pytest.mark.parametrize(("model", "field", "maximum"), KDF_MAXIMUMS)
    def test_a_parameter_at_its_maximum_is_accepted(
        self, model: type[BaseModel], field: str, maximum: int
    ) -> None:
        payload = {**VALID_PAYLOADS[model], field: maximum}

        assert getattr(model.model_validate(payload), field) == maximum

    @pytest.mark.parametrize(("model", "field", "maximum"), KDF_MAXIMUMS)
    def test_a_parameter_above_its_maximum_is_an_error_on_its_field(
        self, model: type[BaseModel], field: str, maximum: int
    ) -> None:
        payload = {**VALID_PAYLOADS[model], field: maximum + 1}

        with pytest.raises(ValidationError) as error_info:
            model.model_validate(payload)

        assert [error["loc"] for error in error_info.value.errors()] == [(field,)]


class TestRequiredFields:
    @pytest.mark.parametrize(
        ("model", "field"),
        [
            pytest.param(model, field, id=f"{model.__name__}-{field}")
            for model, payload in VALID_PAYLOADS.items()
            for field in payload
        ],
    )
    def test_a_missing_field_is_an_error_on_that_field(
        self, model: type[BaseModel], field: str
    ) -> None:
        payload = {**VALID_PAYLOADS[model]}
        del payload[field]

        with pytest.raises(ValidationError) as error_info:
            model.model_validate(payload)

        errors = [(error["type"], error["loc"]) for error in error_info.value.errors()]
        assert errors == [("missing", (field,))]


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
