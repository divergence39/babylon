import base64
import hashlib
from dataclasses import FrozenInstanceError
from typing import cast

import pytest

from babylon.auth.domain.exceptions import UsernameHashValidationError
from babylon.auth.domain.value_objects import UsernameHash

_VALID_HASH = "MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8="


class TestUsernameHash:
    @pytest.mark.parametrize(
        "valid_hash",
        [
            "MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8=",
            "ziciPa56GT7tKXHt5xua255MCsQAAjsFQEQFfWcZyUU=",
        ],
    )
    def test_create_valid_username_hash(self, valid_hash: str) -> None:
        username_hash = UsernameHash(valid_hash)

        assert username_hash.value == valid_hash

    @pytest.mark.parametrize(
        "invalid_hash",
        [
            "",  # empty
            None,  # not a string
            "ab",  # too short
            "invalid@name!",  # too short, not Base64
            "alice in wonderlan",  # too short, contains spaces
            "a" * 33,  # too short, no padding
            "Spike_Spiegel",  # a plain username instead of its hash
        ],
    )
    def test_cannot_create_invalid_username_hash(
        self, invalid_hash: str | None
    ) -> None:
        with pytest.raises(UsernameHashValidationError):
            UsernameHash(cast(str, invalid_hash))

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
        first = UsernameHash("MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8=")
        second = UsernameHash("MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8=")

        assert first == second

    def test_username_hashes_must_be_immutable(self) -> None:
        username_hash = UsernameHash("MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8=")

        with pytest.raises(FrozenInstanceError):
            username_hash.value = "ziciPa56GT7tKXHt5xua255MCsQAAjsFQEQFfWcZyUU="


class TestUsernameHashConfidentiality:
    """The lookup value is a dictionary-checkable digest: it must not be logged."""

    def test_repr_and_str_do_not_reveal_the_lookup_value(self) -> None:
        username_hash = UsernameHash(_VALID_HASH)

        assert _VALID_HASH not in repr(username_hash)
        assert _VALID_HASH not in str(username_hash)

    def test_a_container_repr_does_not_reveal_the_lookup_value(self) -> None:
        assert _VALID_HASH not in repr([UsernameHash(_VALID_HASH)])
