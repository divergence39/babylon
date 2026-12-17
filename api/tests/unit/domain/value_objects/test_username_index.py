import base64
import hashlib
import hmac
from dataclasses import FrozenInstanceError
from typing import cast

import pytest

from babylon.auth.domain.exceptions import UsernameIndexValidationError
from babylon.auth.domain.value_objects import UsernameIndex

VALID_INDEX = "ziciPa56GT7tKXHt5xua255MCsQAAjsFQEQFfWcZyUU="


class TestUsernameIndex:
    def test_accepts_the_base64_encoding_of_an_hmac_sha256_digest(self) -> None:
        digest = hmac.new(b"p" * 32, b"lookup value", hashlib.sha256).digest()
        encoded = base64.b64encode(digest).decode()

        assert UsernameIndex(encoded).value == encoded

    @pytest.mark.parametrize(
        "invalid_index",
        [
            None,  # not a string
            "",  # empty
            "Spike_Spiegel",  # a plain username
            "a" * 44,  # no padding: decodes to 33 bytes
            "a" * 42 + "==",  # two padding characters: decodes to 31 bytes
            "MpY6dddb-ipakoYR7mxT69OdERLt_aocCgrztICn9X8=",  # URL-safe alphabet
            VALID_INDEX + "\n",  # trailing newline
            # Same digest as a valid value, but the unused bits are set.
            "MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X9=",
        ],
    )
    def test_rejects_values_that_are_not_a_canonical_base64_digest(
        self, invalid_index: str | None
    ) -> None:
        with pytest.raises(UsernameIndexValidationError):
            UsernameIndex(cast(str, invalid_index))

    def test_rejection_does_not_echo_the_rejected_value(self) -> None:
        rejected = "Spike_Spiegel"

        with pytest.raises(UsernameIndexValidationError) as error_info:
            UsernameIndex(rejected)

        assert rejected not in str(error_info.value)

    def test_username_indexes_are_equatable(self) -> None:
        assert UsernameIndex(VALID_INDEX) == UsernameIndex(VALID_INDEX)

    def test_username_indexes_must_be_immutable(self) -> None:
        username_index = UsernameIndex(VALID_INDEX)

        with pytest.raises(FrozenInstanceError):
            username_index.value = "MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8="


class TestUsernameIndexConfidentiality:
    """The index identifies a user in storage: it must not be logged."""

    def test_repr_and_str_do_not_reveal_the_index(self) -> None:
        index = UsernameIndex(VALID_INDEX)

        assert VALID_INDEX not in repr(index)
        assert VALID_INDEX not in str(index)

    def test_a_container_repr_does_not_reveal_the_index(self) -> None:
        assert VALID_INDEX not in repr([UsernameIndex(VALID_INDEX)])
