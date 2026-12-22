from babylon.auth.domain.value_objects import UsernameHash
from babylon.auth.infrastructure.crypto.hmac_username_indexer import (
    HmacUsernameIndexer,
)

# Test vector for the cryptographic specification §3.3, computed with OpenSSL 3.5,
# independently of this code base: LOOKUP_VALUE decoded with `openssl base64 -d -A`,
# piped to `openssl dgst -sha256 -mac HMAC -macopt hexkey:<0x70 repeated 32 times>
# -binary`, Base64 encoded with `openssl base64 -A`. The MAC covers the 32 decoded
# bytes of the lookup value, not their Base64 text.
PEPPER = b"p" * 32
LOOKUP_VALUE = UsernameHash("MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8=")
EXPECTED_INDEX = "Ory8UiXTeP2Qi1G41r69juKnohE9M4O+I+A7kpcCmVI="


class TestHmacUsernameIndexer:
    def test_the_index_is_the_hmac_sha256_of_the_decoded_lookup_value(self) -> None:
        """Pins the ADR-009 construction: a change here orphans every stored user."""
        index = HmacUsernameIndexer(pepper=PEPPER).compute_index(LOOKUP_VALUE)

        assert index.value == EXPECTED_INDEX
