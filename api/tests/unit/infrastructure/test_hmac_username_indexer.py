import base64
import hashlib
import hmac

from babylon.auth.domain.value_objects import UsernameHash
from babylon.auth.infrastructure.crypto.hmac_username_indexer import (
    HmacUsernameIndexer,
)

PEPPER = b"p" * 32
LOOKUP_VALUE = UsernameHash("MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8=")
OTHER_LOOKUP_VALUE = UsernameHash("a" * 42 + "A=")


class TestHmacUsernameIndexer:
    def test_index_is_hmac_sha256_of_the_decoded_lookup_value(self) -> None:
        """Pins the ADR-009 construction: a change here orphans every stored user."""
        expected_digest = hmac.new(
            PEPPER, base64.b64decode(LOOKUP_VALUE.value), hashlib.sha256
        ).digest()

        index = HmacUsernameIndexer(pepper=PEPPER).compute_index(LOOKUP_VALUE)

        assert index.value == base64.b64encode(expected_digest).decode()

    def test_index_differs_from_the_lookup_value(self) -> None:
        index = HmacUsernameIndexer(pepper=PEPPER).compute_index(LOOKUP_VALUE)

        assert index.value != LOOKUP_VALUE.value

    def test_same_lookup_value_and_pepper_yield_the_same_index(self) -> None:
        indexer = HmacUsernameIndexer(pepper=PEPPER)

        assert indexer.compute_index(LOOKUP_VALUE) == indexer.compute_index(
            LOOKUP_VALUE
        )

    def test_different_peppers_yield_different_indexes(self) -> None:
        first = HmacUsernameIndexer(pepper=b"a" * 32).compute_index(LOOKUP_VALUE)
        second = HmacUsernameIndexer(pepper=b"b" * 32).compute_index(LOOKUP_VALUE)

        assert first != second

    def test_different_lookup_values_yield_different_indexes(self) -> None:
        indexer = HmacUsernameIndexer(pepper=PEPPER)

        assert indexer.compute_index(LOOKUP_VALUE) != indexer.compute_index(
            OTHER_LOOKUP_VALUE
        )

    def test_index_cannot_be_computed_without_the_pepper(self) -> None:
        unkeyed_digest = hashlib.sha256(base64.b64decode(LOOKUP_VALUE.value)).digest()

        index = HmacUsernameIndexer(pepper=PEPPER).compute_index(LOOKUP_VALUE)

        assert index.value != base64.b64encode(unkeyed_digest).decode()
