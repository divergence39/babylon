import base64
import hashlib
import hmac

import pytest

from babylon.auth.domain.exceptions import UsernameIndexValidationError
from babylon.auth.domain.value_objects import UsernameIndex
from tests.unit.base64_cases import VALID_BASE64


class TestUsernameIndex:
    def test_the_encoding_of_an_hmac_sha256_digest_is_accepted(self) -> None:
        digest = hmac.new(b"p" * 32, b"lookup value", hashlib.sha256).digest()
        encoded = base64.b64encode(digest).decode()

        assert UsernameIndex(encoded).value == encoded

    def test_a_plain_username_is_rejected(self) -> None:
        with pytest.raises(UsernameIndexValidationError):
            UsernameIndex("Spike_Spiegel")

    def test_rejection_does_not_echo_the_rejected_value(self) -> None:
        rejected = "Spike_Spiegel"

        with pytest.raises(UsernameIndexValidationError) as error_info:
            UsernameIndex(rejected)

        assert rejected not in str(error_info.value)


class TestUsernameIndexConfidentiality:
    """The index identifies a user in storage: it must not be logged."""

    def test_repr_and_str_do_not_reveal_the_index(self) -> None:
        index = UsernameIndex(VALID_BASE64)

        assert VALID_BASE64 not in repr(index)
        assert VALID_BASE64 not in str(index)

    def test_a_container_repr_does_not_reveal_the_index(self) -> None:
        assert VALID_BASE64 not in repr([UsernameIndex(VALID_BASE64)])
