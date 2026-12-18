import base64
import traceback
from dataclasses import FrozenInstanceError
from typing import cast

import pytest

from babylon.auth.domain.exceptions import SessionTokenValidationError
from babylon.auth.domain.value_objects import SessionToken

VALID_TOKEN = base64.b64encode(bytes(range(32))).decode()
OTHER_VALID_TOKEN = base64.b64encode(b"t" * 32).decode()


class TestSessionToken:
    def test_accepts_the_canonical_base64_encoding_of_32_bytes(self) -> None:
        assert SessionToken(VALID_TOKEN).value == VALID_TOKEN

    @pytest.mark.parametrize(
        "invalid_token",
        [
            "",  # empty
            None,  # not a string
            "a" * 43,  # too short
            "a" * 44,  # Base64 alphabet but no padding: decodes to 33 bytes
            "a" * 42 + "==",  # two padding characters: decodes to 31 bytes
            "!" * 44,  # right length, not Base64
            VALID_TOKEN + "\n",  # trailing newline
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh-=",  # URL-safe alphabet
            # Decodes to the same 32 bytes as VALID_TOKEN but sets the two unused
            # bits of the last character, so it is not the canonical encoding.
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9=",
        ],
    )
    def test_rejects_values_that_are_not_a_canonical_base64_32_byte_token(
        self, invalid_token: str | None
    ) -> None:
        with pytest.raises(SessionTokenValidationError):
            SessionToken(cast(str, invalid_token))

    def test_tokens_with_the_same_value_are_equal(self) -> None:
        assert SessionToken(VALID_TOKEN) == SessionToken(VALID_TOKEN)

    def test_tokens_with_different_values_are_not_equal(self) -> None:
        assert SessionToken(VALID_TOKEN) != SessionToken(OTHER_VALID_TOKEN)

    def test_a_token_is_not_equal_to_a_plain_string(self) -> None:
        assert SessionToken(VALID_TOKEN) != VALID_TOKEN

    def test_tokens_must_be_immutable(self) -> None:
        token = SessionToken(VALID_TOKEN)

        with pytest.raises(FrozenInstanceError):
            token.value = OTHER_VALID_TOKEN


class TestSessionTokenConfidentiality:
    """The token is a bearer credential: no representation of it may carry it."""

    def test_repr_and_str_do_not_reveal_the_token(self) -> None:
        token = SessionToken(VALID_TOKEN)

        assert VALID_TOKEN not in repr(token)
        assert VALID_TOKEN not in str(token)

    def test_a_container_repr_does_not_reveal_the_token(self) -> None:
        assert VALID_TOKEN not in repr([SessionToken(VALID_TOKEN)])

    def test_validation_error_does_not_echo_the_rejected_value(self) -> None:
        # Almost a valid token: exactly what a client typo or a truncated log
        # would contain, so it must not be echoed back.
        rejected_token = VALID_TOKEN[:-2] + "9="

        with pytest.raises(SessionTokenValidationError) as error_info:
            SessionToken(rejected_token)

        formatted = "".join(traceback.format_exception(error_info.value))
        assert rejected_token not in formatted
