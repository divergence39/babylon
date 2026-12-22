import base64
import hashlib

import pytest

from babylon.auth.domain.exceptions import UsernameHashValidationError
from babylon.auth.domain.value_objects import UsernameHash
from tests.unit.base64_cases import VALID_BASE64


class TestUsernameHash:
    def test_the_encoding_of_a_sha256_digest_is_accepted(self) -> None:
        encoded = base64.b64encode(hashlib.sha256(b"spike.spiegel").digest()).decode()

        assert UsernameHash(encoded).value == encoded

    def test_a_plain_username_is_rejected(self) -> None:
        with pytest.raises(UsernameHashValidationError):
            UsernameHash("Spike_Spiegel")


class TestUsernameHashConfidentiality:
    """The lookup value is a dictionary-checkable digest: it must not be logged."""

    def test_repr_and_str_do_not_reveal_the_lookup_value(self) -> None:
        username_hash = UsernameHash(VALID_BASE64)

        assert VALID_BASE64 not in repr(username_hash)
        assert VALID_BASE64 not in str(username_hash)

    def test_a_container_repr_does_not_reveal_the_lookup_value(self) -> None:
        assert VALID_BASE64 not in repr([UsernameHash(VALID_BASE64)])
