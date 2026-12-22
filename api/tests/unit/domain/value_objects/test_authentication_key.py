import traceback

import pytest

from babylon.auth.domain.exceptions import AuthenticationKeyValidationError
from babylon.auth.domain.value_objects import AuthenticationKey
from tests.unit.base64_cases import ARGON2ID_PHC_STRING, VALID_BASE64


class TestAuthenticationKey:
    def test_the_argon2id_string_clients_used_to_send_is_rejected(self) -> None:
        with pytest.raises(AuthenticationKeyValidationError):
            AuthenticationKey(ARGON2ID_PHC_STRING)


class TestAuthenticationKeyConfidentiality:
    """The key is a live credential: no representation of it may carry its value."""

    def test_repr_and_str_do_not_reveal_the_key(self) -> None:
        key = AuthenticationKey(VALID_BASE64)

        assert VALID_BASE64 not in repr(key)
        assert VALID_BASE64 not in str(key)

    def test_a_container_repr_does_not_reveal_the_key(self) -> None:
        assert VALID_BASE64 not in repr([AuthenticationKey(VALID_BASE64)])

    def test_validation_error_does_not_echo_the_rejected_value(self) -> None:
        # Almost a valid key: exactly what a client typo or a truncated log
        # would contain, so it must not be echoed back.
        rejected_key = VALID_BASE64[:-2] + "9="

        with pytest.raises(AuthenticationKeyValidationError) as error_info:
            AuthenticationKey(rejected_key)

        formatted = "".join(traceback.format_exception(error_info.value))
        assert rejected_key not in formatted
