import base64
import hashlib
from typing import cast

import pytest

from babylon.auth.domain.exceptions import UsernameHashValidationError
from babylon.auth.domain.value_objects import UsernameHash


class TestUsernameHash:
    @pytest.mark.parametrize(
        "valid_user",
        [
            "MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8=",
            "ziciPa56GT7tKXHt5xua255MCsQAAjsFQEQFfWcZyUU=",
        ],
    )
    def test_create_valid_username_hash(self, valid_user: str) -> None:
        username_hash = UsernameHash(valid_user)

        assert username_hash.value == valid_user

    @pytest.mark.parametrize(
        "invalid_name",
        [
            "",  # empty
            None,
            "ab",  # Too Short (length 2)
            "invalid@name!",  # Invalid characters
            "alice in wonderlan",  # No whitespaces
            "a" * 33,  # Too Long (length 33)
            "Spike_Spiegel",  # Not hashed
        ],
    )
    def test_cannot_create_invalid_username_hash(
        self, invalid_name: str | None
    ) -> None:
        with pytest.raises(UsernameHashValidationError):
            UsernameHash(cast(str, invalid_name))

    def test_accepts_the_base64_encoding_of_a_sha256_digest(self) -> None:
        digest = base64.b64encode(hashlib.sha256(b"spike.spiegel").digest()).decode()

        assert UsernameHash(digest).value == digest

    @pytest.mark.parametrize(
        "invalid_hash",
        [
            "!" * 44,  # right length, not Base64
            " " * 44,  # right length, only whitespace
            chr(0x1F600) * 44,  # right length, not even ASCII
            "a" * 44,  # Base64 alphabet but no padding: decodes to 33 bytes
            "a" * 42 + "==",  # two padding characters: decodes to 31 bytes
            "a" * 20 + "=" + "a" * 23,  # padding in the middle
            "MpY6dddb-ipakoYR7mxT69OdERLt_aocCgrztICn9X8=",  # URL-safe alphabet
            "MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8=\n",  # trailing newline
            # Decodes to the same digest as the valid "...n9X8=" but sets the
            # two unused bits of the last character, so it is not canonical.
            "MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X9=",
        ],
    )
    def test_rejects_values_that_are_not_a_base64_sha256_digest(
        self, invalid_hash: str
    ) -> None:
        with pytest.raises(UsernameHashValidationError):
            UsernameHash(invalid_hash)

    def test_username_hashes_are_equatable(self) -> None:
        user1 = UsernameHash("MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8=")
        user2 = UsernameHash("MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8=")

        assert user1 == user2

    def test_username_hashes_must_be_immutable(self) -> None:
        username = UsernameHash("MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8=")

        with pytest.raises((AttributeError, UsernameHashValidationError)):
            username.value = "ziciPa56GT7tKXHt5xua255MCsQAAjsFQEQFfWcZyUU="
