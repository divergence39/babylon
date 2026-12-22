import base64
import hashlib
from typing import cast

import pytest

from babylon.auth.domain.exceptions import AuthenticationVerifierValidationError
from babylon.auth.domain.value_objects import AuthenticationVerifier

VALID_VERIFIER = base64.b64encode(hashlib.sha256(b"verifier").digest()).decode()


class TestAuthenticationVerifier:
    def test_accepts_the_canonical_base64_encoding_of_an_hmac_sha256_digest(
        self,
    ) -> None:
        assert AuthenticationVerifier(VALID_VERIFIER).value == VALID_VERIFIER

    @pytest.mark.parametrize(
        "invalid_verifier",
        [
            "",  # empty
            None,  # not a string
            "a" * 44,  # Base64 alphabet but no padding: decodes to 33 bytes
            VALID_VERIFIER + "\n",  # trailing newline
            # The format the column held before ADR-010.
            "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$YQ",
        ],
    )
    def test_rejects_values_that_are_not_a_canonical_base64_digest(
        self, invalid_verifier: str | None
    ) -> None:
        with pytest.raises(AuthenticationVerifierValidationError):
            AuthenticationVerifier(cast(str, invalid_verifier))

    def test_repr_does_not_reveal_the_verifier(self) -> None:
        # With the pepper, a verifier lets an attacker test master password
        # guesses offline: keep it out of logs too.
        assert VALID_VERIFIER not in repr(AuthenticationVerifier(VALID_VERIFIER))
