import base64
import hashlib
import traceback
from dataclasses import FrozenInstanceError
from typing import cast

import pytest

from babylon.auth.domain.exceptions import SessionTokenHashValidationError
from babylon.auth.domain.value_objects import SessionTokenHash

VALID_HASH = base64.b64encode(hashlib.sha256(b"token").digest()).decode()
OTHER_VALID_HASH = base64.b64encode(hashlib.sha256(b"other").digest()).decode()


class TestSessionTokenHash:
    def test_accepts_the_canonical_base64_encoding_of_a_sha256_digest(self) -> None:
        assert SessionTokenHash(VALID_HASH).value == VALID_HASH

    @pytest.mark.parametrize(
        "invalid_hash",
        [
            "",  # empty
            None,  # not a string
            "a" * 43,  # too short
            "a" * 44,  # Base64 alphabet but no padding: decodes to 33 bytes
            VALID_HASH + "\n",  # trailing newline
            # Decodes to the same 32 bytes as a valid digest but sets the two
            # unused bits of the last character: not the canonical encoding.
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9=",
        ],
    )
    def test_rejects_values_that_are_not_a_canonical_base64_digest(
        self, invalid_hash: str | None
    ) -> None:
        with pytest.raises(SessionTokenHashValidationError):
            SessionTokenHash(cast(str, invalid_hash))

    def test_hashes_with_the_same_value_are_equal(self) -> None:
        assert SessionTokenHash(VALID_HASH) == SessionTokenHash(VALID_HASH)

    def test_hashes_with_different_values_are_not_equal(self) -> None:
        assert SessionTokenHash(VALID_HASH) != SessionTokenHash(OTHER_VALID_HASH)

    def test_equal_hashes_can_key_the_same_dictionary_entry(self) -> None:
        sessions = {SessionTokenHash(VALID_HASH): "session"}

        assert sessions[SessionTokenHash(VALID_HASH)] == "session"

    def test_hashes_must_be_immutable(self) -> None:
        token_hash = SessionTokenHash(VALID_HASH)

        with pytest.raises(FrozenInstanceError):
            token_hash.value = OTHER_VALID_HASH

    def test_repr_does_not_reveal_the_hash(self) -> None:
        assert VALID_HASH not in repr(SessionTokenHash(VALID_HASH))

    def test_validation_error_does_not_echo_the_rejected_value(self) -> None:
        rejected_hash = VALID_HASH[:-2] + "9="

        with pytest.raises(SessionTokenHashValidationError) as error_info:
            SessionTokenHash(rejected_hash)

        formatted = "".join(traceback.format_exception(error_info.value))
        assert rejected_hash not in formatted
