import base64
import hashlib
import hmac

import pytest

from babylon.auth.domain.exceptions import AuthenticationVerifierValidationError
from babylon.auth.domain.value_objects import AuthenticationVerifier
from tests.unit.base64_cases import ARGON2ID_PHC_STRING, VALID_BASE64


class TestAuthenticationVerifier:
    def test_the_encoding_of_an_hmac_sha256_digest_is_accepted(self) -> None:
        digest = hmac.new(b"p" * 32, b"authentication key", hashlib.sha256).digest()
        encoded = base64.b64encode(digest).decode()

        assert AuthenticationVerifier(encoded).value == encoded

    def test_the_argon2id_string_the_column_used_to_hold_is_rejected(self) -> None:
        with pytest.raises(AuthenticationVerifierValidationError):
            AuthenticationVerifier(ARGON2ID_PHC_STRING)

    def test_repr_does_not_reveal_the_verifier(self) -> None:
        # With the pepper, a verifier lets an attacker test master password
        # guesses offline: keep it out of logs too.
        assert VALID_BASE64 not in repr(AuthenticationVerifier(VALID_BASE64))
