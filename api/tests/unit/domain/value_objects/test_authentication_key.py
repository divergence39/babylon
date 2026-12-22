import pytest

from babylon.auth.domain.exceptions import AuthenticationKeyValidationError
from babylon.auth.domain.value_objects import AuthenticationKey
from tests.unit.base64_cases import ARGON2ID_PHC_STRING


class TestAuthenticationKey:
    def test_the_argon2id_string_clients_used_to_send_is_rejected(self) -> None:
        with pytest.raises(AuthenticationKeyValidationError):
            AuthenticationKey(ARGON2ID_PHC_STRING)
