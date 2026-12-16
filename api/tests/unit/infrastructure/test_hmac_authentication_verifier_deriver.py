import base64

from babylon.auth.domain.value_objects import AuthenticationKey
from babylon.auth.infrastructure.crypto.hmac_authentication_verifier_deriver import (
    HmacAuthenticationVerifierDeriver,
)

# Test vector for the cryptographic specification §5.1, computed once with
# OpenSSL 3.5, independently of this code base: KEY decoded with
# `openssl base64 -d -A` into key.bin (the bytes 0x00..0x1f), then
# `openssl dgst -sha256 -mac HMAC -macopt hexkey:<0x70 repeated 32 times>
# -binary key.bin`, Base64 encoded with `openssl base64 -A`. The MAC covers the
# 32 decoded key bytes, not their Base64 text.
PEPPER = b"p" * 32
KEY = AuthenticationKey("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=")
EXPECTED_VERIFIER = "C5m9s2CqPqDrda+Am6hD7nTcpHq2UhSZkS8/xgaDsTE="

OTHER_KEY = AuthenticationKey(base64.b64encode(b"k" * 32).decode())


class TestHmacAuthenticationVerifierDeriver:
    def test_verifier_matches_the_specification_test_vector(self) -> None:
        verifier = HmacAuthenticationVerifierDeriver(pepper=PEPPER).derive_verifier(KEY)

        assert verifier.value == EXPECTED_VERIFIER

    def test_different_keys_yield_different_verifiers(self) -> None:
        deriver = HmacAuthenticationVerifierDeriver(pepper=PEPPER)

        assert deriver.derive_verifier(KEY) != deriver.derive_verifier(OTHER_KEY)

    def test_a_verifier_sent_back_as_a_key_does_not_reproduce_itself(self) -> None:
        """Issue #32: a verifier read from the database is not a credential."""
        deriver = HmacAuthenticationVerifierDeriver(pepper=PEPPER)
        stored_verifier = deriver.derive_verifier(KEY)

        replayed = deriver.derive_verifier(AuthenticationKey(stored_verifier.value))

        assert replayed != stored_verifier
