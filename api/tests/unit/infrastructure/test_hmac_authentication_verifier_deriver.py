import base64

from babylon.auth.domain.value_objects import AuthenticationKey
from babylon.auth.infrastructure.crypto.hmac_authentication_verifier_deriver import (
    HmacAuthenticationVerifierDeriver,
)

# Test vector for the cryptographic specification §5.1, computed once with
# OpenSSL 3.5, independently of this code base: AUTHENTICATION_KEY decoded with
# `openssl base64 -d -A` into key.bin (the bytes 0x00..0x1f), then
# `openssl dgst -sha256 -mac HMAC -macopt hexkey:<0x70 repeated 32 times>
# -binary key.bin`, Base64 encoded with `openssl base64 -A`. The MAC covers the
# 32 decoded key bytes, not their Base64 text.
PEPPER = b"p" * 32
AUTHENTICATION_KEY = AuthenticationKey("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=")
EXPECTED_VERIFIER = "C5m9s2CqPqDrda+Am6hD7nTcpHq2UhSZkS8/xgaDsTE="

OTHER_AUTHENTICATION_KEY = AuthenticationKey(base64.b64encode(b"k" * 32).decode())


class TestHmacAuthenticationVerifierDeriver:
    def test_the_verifier_is_the_hmac_sha256_of_the_decoded_key(self) -> None:
        verifier = HmacAuthenticationVerifierDeriver(pepper=PEPPER).derive_verifier(
            AUTHENTICATION_KEY
        )

        assert verifier.value == EXPECTED_VERIFIER

    def test_different_authentication_keys_yield_different_verifiers(self) -> None:
        """Otherwise another key would open the account."""
        deriver = HmacAuthenticationVerifierDeriver(pepper=PEPPER)

        first = deriver.derive_verifier(AUTHENTICATION_KEY)
        second = deriver.derive_verifier(OTHER_AUTHENTICATION_KEY)

        assert first != second
