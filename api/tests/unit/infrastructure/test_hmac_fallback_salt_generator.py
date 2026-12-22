import base64
import hashlib

import pytest

from babylon.auth.domain.value_objects import UsernameHash
from babylon.auth.infrastructure.crypto.hmac_fallback_salt_generator import (
    HmacFallbackSaltGenerator,
)

# Test vector for the cryptographic specification §5.2, computed with OpenSSL 3.5,
# independently of this code base: `printf '%s' <LOOKUP_VALUE>` piped to
# `openssl dgst -sha256 -mac HMAC -macopt hexkey:<0x6b repeated 32 times> -binary`,
# Base64 encoded with `openssl base64 -A`. The MAC covers the 44 ASCII characters
# of the Base64 lookup value, not the 32 bytes they decode to.
HMAC_KEY = b"k" * 32
LOOKUP_VALUE = UsernameHash("MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8=")
EXPECTED_SALT = "Vh67R6l7WbXnMAorUA49P2RXAWVj5KlFOuNCQhfWPDA="

OTHER_LOOKUP_VALUE = UsernameHash("a" * 42 + "A=")


class TestHmacFallbackSaltGenerator:
    def test_the_salt_is_the_hmac_sha256_of_the_base64_lookup_value(self) -> None:
        """A change here changes every decoy, which reveals who has no account."""
        salt = HmacFallbackSaltGenerator(key=HMAC_KEY).generate_fallback_salt(
            LOOKUP_VALUE
        )

        assert salt.value == EXPECTED_SALT

    def test_the_same_lookup_value_yields_the_same_salt(self) -> None:
        """The salt of an account is stable: a decoy that changed would stand out."""
        generator = HmacFallbackSaltGenerator(key=HMAC_KEY)

        first = generator.generate_fallback_salt(LOOKUP_VALUE)
        second = generator.generate_fallback_salt(LOOKUP_VALUE)

        assert first == second

    def test_different_lookup_values_yield_different_salts(self) -> None:
        """A salt shared by several usernames would mark all of them as unknown."""
        generator = HmacFallbackSaltGenerator(key=HMAC_KEY)

        first = generator.generate_fallback_salt(LOOKUP_VALUE)
        second = generator.generate_fallback_salt(OTHER_LOOKUP_VALUE)

        assert first != second

    def test_different_keys_yield_different_salts(self) -> None:
        first = HmacFallbackSaltGenerator(key=b"a" * 32)
        second = HmacFallbackSaltGenerator(key=b"b" * 32)

        assert first.generate_fallback_salt(
            LOOKUP_VALUE
        ) != second.generate_fallback_salt(LOOKUP_VALUE)

    # The two digests that anyone holding the lookup value would try.
    @pytest.mark.parametrize(
        "public_input",
        [
            pytest.param(LOOKUP_VALUE.value.encode(), id="base64-text"),
            pytest.param(base64.b64decode(LOOKUP_VALUE.value), id="decoded-bytes"),
        ],
    )
    def test_the_salt_cannot_be_computed_without_the_key(
        self, public_input: bytes
    ) -> None:
        unkeyed_digest = hashlib.sha256(public_input).digest()

        salt = HmacFallbackSaltGenerator(key=HMAC_KEY).generate_fallback_salt(
            LOOKUP_VALUE
        )

        assert salt.value != base64.b64encode(unkeyed_digest).decode()

    def test_the_salt_looks_like_a_real_one_base64_of_32_bytes(self) -> None:
        salt = HmacFallbackSaltGenerator(key=HMAC_KEY).generate_fallback_salt(
            LOOKUP_VALUE
        )

        assert len(salt.value) == 44
        assert len(base64.b64decode(salt.value, validate=True)) == 32
