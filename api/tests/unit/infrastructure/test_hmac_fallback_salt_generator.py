import base64
import hashlib

from babylon.auth.domain.value_objects import UsernameHash
from babylon.auth.infrastructure.crypto.hmac_fallback_salt_generator import (
    HmacFallbackSaltGenerator,
)

KEY = b"k" * 32
USERNAME_HASH = UsernameHash("MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8=")
OTHER_USERNAME_HASH = UsernameHash("a" * 42 + "A=")


class TestHmacFallbackSaltGenerator:
    def test_same_username_hash_yields_same_salt(self) -> None:
        generator = HmacFallbackSaltGenerator(key=KEY)

        first = generator.generate_fallback_salt(USERNAME_HASH)
        second = generator.generate_fallback_salt(USERNAME_HASH)

        assert first == second

    def test_different_username_hashes_yield_different_salts(self) -> None:
        generator = HmacFallbackSaltGenerator(key=KEY)

        first = generator.generate_fallback_salt(USERNAME_HASH)
        second = generator.generate_fallback_salt(OTHER_USERNAME_HASH)

        assert first != second

    def test_different_keys_yield_different_salts(self) -> None:
        first = HmacFallbackSaltGenerator(key=b"a" * 32)
        second = HmacFallbackSaltGenerator(key=b"b" * 32)

        assert first.generate_fallback_salt(
            USERNAME_HASH
        ) != second.generate_fallback_salt(USERNAME_HASH)

    def test_salt_cannot_be_computed_without_the_key(self) -> None:
        unkeyed_digest = hashlib.sha256(USERNAME_HASH.value.encode()).digest()

        salt = HmacFallbackSaltGenerator(key=KEY).generate_fallback_salt(USERNAME_HASH)

        assert salt.value != base64.b64encode(unkeyed_digest).decode()

    def test_salt_looks_like_a_real_one_base64_of_32_bytes(self) -> None:
        salt = HmacFallbackSaltGenerator(key=KEY).generate_fallback_salt(USERNAME_HASH)

        assert len(salt.value) == 44
        assert len(base64.b64decode(salt.value, validate=True)) == 32
