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


class TestHmacFallbackSaltGenerator:
    def test_the_salt_is_the_hmac_sha256_of_the_base64_lookup_value(self) -> None:
        """A change here changes every decoy, which reveals who has no account."""
        salt = HmacFallbackSaltGenerator(key=HMAC_KEY).generate_fallback_salt(
            LOOKUP_VALUE
        )

        assert salt.value == EXPECTED_SALT
