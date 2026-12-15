import base64
import hashlib
import hmac

from babylon.auth.domain.value_objects import AuthenticationKey
from babylon.auth.infrastructure.crypto.hmac_authentication_verifier_deriver import (
    HmacAuthenticationVerifierDeriver,
)

PEPPER = b"p" * 32
KEY_BYTES = bytes(range(32))
KEY = AuthenticationKey(base64.b64encode(KEY_BYTES).decode())
OTHER_KEY = AuthenticationKey(base64.b64encode(b"k" * 32).decode())


class TestHmacAuthenticationVerifierDeriver:
    def test_verifier_is_hmac_sha256_of_the_decoded_key_under_the_pepper(
        self,
    ) -> None:
        # ADR-010: the MAC covers the 32 key bytes, not their Base64 text.
        expected = hmac.new(PEPPER, KEY_BYTES, hashlib.sha256).digest()

        verifier = HmacAuthenticationVerifierDeriver(pepper=PEPPER).derive_verifier(KEY)

        assert base64.b64decode(verifier.value, validate=True) == expected

    def test_same_key_and_pepper_yield_the_same_verifier(self) -> None:
        deriver = HmacAuthenticationVerifierDeriver(pepper=PEPPER)

        assert deriver.derive_verifier(KEY) == deriver.derive_verifier(KEY)

    def test_different_keys_yield_different_verifiers(self) -> None:
        deriver = HmacAuthenticationVerifierDeriver(pepper=PEPPER)

        assert deriver.derive_verifier(KEY) != deriver.derive_verifier(OTHER_KEY)

    def test_different_peppers_yield_different_verifiers(self) -> None:
        first = HmacAuthenticationVerifierDeriver(pepper=b"a" * 32)
        second = HmacAuthenticationVerifierDeriver(pepper=b"b" * 32)

        assert first.derive_verifier(KEY) != second.derive_verifier(KEY)

    def test_verifier_differs_from_the_key_it_was_derived_from(self) -> None:
        verifier = HmacAuthenticationVerifierDeriver(pepper=PEPPER).derive_verifier(KEY)

        assert verifier.value != KEY.value

    def test_verifier_cannot_be_computed_without_the_pepper(self) -> None:
        unpeppered_digest = hashlib.sha256(KEY_BYTES).digest()

        verifier = HmacAuthenticationVerifierDeriver(pepper=PEPPER).derive_verifier(KEY)

        assert verifier.value != base64.b64encode(unpeppered_digest).decode()

    def test_a_verifier_sent_back_as_a_key_does_not_reproduce_itself(self) -> None:
        """Issue #32: a verifier read from the database is not a credential."""
        deriver = HmacAuthenticationVerifierDeriver(pepper=PEPPER)
        stored_verifier = deriver.derive_verifier(KEY)

        replayed = deriver.derive_verifier(AuthenticationKey(stored_verifier.value))

        assert replayed != stored_verifier
