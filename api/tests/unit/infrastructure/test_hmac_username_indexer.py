from babylon.auth.domain.value_objects import UsernameHash, UsernameIndex
from babylon.auth.infrastructure.crypto.hmac_username_indexer import (
    HmacUsernameIndexer,
)

# Test vector computed independently with OpenSSL, not with Python's hmac: the
# Base64-decoded lookup value piped to "openssl dgst -sha256 -hmac <pepper>".
PEPPER = b"p" * 32
LOOKUP_VALUE = UsernameHash("MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8=")
EXPECTED_INDEX = UsernameIndex("Ory8UiXTeP2Qi1G41r69juKnohE9M4O+I+A7kpcCmVI=")


class TestHmacUsernameIndexer:
    def test_index_matches_the_hmac_sha256_test_vector(self) -> None:
        """Pins the ADR-009 construction: a change here orphans every stored user."""
        index = HmacUsernameIndexer(pepper=PEPPER).compute_index(LOOKUP_VALUE)

        assert index == EXPECTED_INDEX
