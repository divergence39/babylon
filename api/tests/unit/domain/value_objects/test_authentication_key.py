import base64
import traceback
from dataclasses import FrozenInstanceError
from typing import cast

import pytest

from babylon.auth.domain.exceptions import AuthenticationKeyValidationError
from babylon.auth.domain.value_objects import AuthenticationKey

VALID_KEY = base64.b64encode(bytes(range(32))).decode()
OTHER_VALID_KEY = base64.b64encode(b"k" * 32).decode()


class TestAuthenticationKey:
    def test_accepts_the_canonical_base64_encoding_of_32_bytes(self) -> None:
        assert AuthenticationKey(VALID_KEY).value == VALID_KEY

    @pytest.mark.parametrize(
        "invalid_key",
        [
            "",  # empty
            None,  # not a string
            "a" * 43,  # too short
            "!" * 44,  # right length, not Base64
            chr(0x1F600) * 44,  # right length, not even ASCII
            # Unicode decimal digits (Arabic-Indic zero): only explicit ASCII
            # classes reject them, `\w` or `\d` would not.
            chr(0x0660) * 42 + "A=",
            "a" * 44,  # Base64 alphabet but no padding: decodes to 33 bytes
            "a" * 42 + "==",  # two padding characters: decodes to 31 bytes
            "a" * 20 + "=" + "a" * 23,  # padding in the middle
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",  # trailing newline
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh-=",  # URL-safe alphabet
            # Decodes to the same 32 bytes as VALID_KEY but sets the two unused
            # bits of the last character, so it is not the canonical encoding.
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9=",
            # An Argon2id PHC string, the format clients used to send.
            "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$YQ",
        ],
    )
    def test_rejects_values_that_are_not_a_canonical_base64_32_byte_key(
        self, invalid_key: str | None
    ) -> None:
        with pytest.raises(AuthenticationKeyValidationError):
            AuthenticationKey(cast(str, invalid_key))

    def test_keys_with_the_same_value_are_equal(self) -> None:
        assert AuthenticationKey(VALID_KEY) == AuthenticationKey(VALID_KEY)

    def test_keys_with_different_values_are_not_equal(self) -> None:
        assert AuthenticationKey(VALID_KEY) != AuthenticationKey(OTHER_VALID_KEY)

    def test_keys_must_be_immutable(self) -> None:
        key = AuthenticationKey(VALID_KEY)

        with pytest.raises(FrozenInstanceError):
            key.value = OTHER_VALID_KEY


class TestAuthenticationKeyConfidentiality:
    """The key is a live credential: no representation of it may carry its value."""

    def test_repr_and_str_do_not_reveal_the_key(self) -> None:
        key = AuthenticationKey(VALID_KEY)

        assert VALID_KEY not in repr(key)
        assert VALID_KEY not in str(key)

    def test_a_container_repr_does_not_reveal_the_key(self) -> None:
        assert VALID_KEY not in repr([AuthenticationKey(VALID_KEY)])

    def test_validation_error_does_not_echo_the_rejected_value(self) -> None:
        # Almost a valid key: exactly what a client typo or a truncated log
        # would contain, so it must not be echoed back.
        rejected_key = VALID_KEY[:-2] + "9="

        with pytest.raises(AuthenticationKeyValidationError) as error_info:
            AuthenticationKey(rejected_key)

        formatted = "".join(traceback.format_exception(error_info.value))
        assert rejected_key not in formatted
