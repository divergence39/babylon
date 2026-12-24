import pytest

from babylon.auth.domain.exceptions import AuthenticationVerifierValidationError
from babylon.auth.domain.value_objects import AuthenticationVerifier
from tests.unit.base64_cases import ARGON2ID_PHC_STRING


class TestAuthenticationVerifier:
    def test_the_argon2id_string_the_column_used_to_hold_is_rejected(self) -> None:
        with pytest.raises(AuthenticationVerifierValidationError):
            AuthenticationVerifier(ARGON2ID_PHC_STRING)
