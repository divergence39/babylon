import traceback

import pytest

from babylon.auth.domain.exceptions import SessionTokenValidationError
from babylon.auth.domain.value_objects import SessionToken
from tests.unit.base64_cases import VALID_BASE64


class TestSessionTokenConfidentiality:
    """The token is a bearer credential: no representation of it may carry it."""

    def test_repr_and_str_do_not_reveal_the_token(self) -> None:
        token = SessionToken(VALID_BASE64)

        assert VALID_BASE64 not in repr(token)
        assert VALID_BASE64 not in str(token)

    def test_validation_error_does_not_echo_the_rejected_value(self) -> None:
        # Almost a valid token: exactly what a client typo or a truncated log
        # would contain, so it must not be echoed back.
        rejected_token = VALID_BASE64[:-2] + "9="

        with pytest.raises(SessionTokenValidationError) as error_info:
            SessionToken(rejected_token)

        formatted = "".join(traceback.format_exception(error_info.value))
        assert rejected_token not in formatted
