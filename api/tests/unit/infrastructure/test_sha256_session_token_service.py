import base64

from babylon.auth.domain.value_objects import SessionToken
from babylon.auth.infrastructure.crypto.sha256_session_token_service import (
    Sha256SessionTokenService,
)

# Test vector for the cryptographic specification §5.3. The token is the bytes
# 0x00..0x1f; the expected hash was computed independently of this code base
# with OpenSSL: `printf 'babylon/session-token/v1\0'` followed by the 32 token
# bytes, piped to `openssl dgst -sha256 -binary | openssl base64 -A`. The hash
# covers the 32 decoded token bytes, not their Base64 text.
TOKEN = SessionToken("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=")
EXPECTED_HASH = "TCKK4A9ZoOZeQgmuwwzPzTn1TeL5v/+PmW4lJqxE7sg="

OTHER_TOKEN = SessionToken(base64.b64encode(b"k" * 32).decode())


class TestSha256SessionTokenServiceGeneration:
    def test_generated_token_decodes_to_32_bytes(self) -> None:
        token = Sha256SessionTokenService().generate_token()

        assert len(base64.b64decode(token.value, validate=True)) == 32

    def test_generated_tokens_differ(self) -> None:
        service = Sha256SessionTokenService()

        assert service.generate_token() != service.generate_token()


class TestSha256SessionTokenServiceHashing:
    def test_hash_matches_the_specification_test_vector(self) -> None:
        token_hash = Sha256SessionTokenService().hash_token(TOKEN)

        assert token_hash.value == EXPECTED_HASH

    def test_same_token_yields_the_same_hash(self) -> None:
        service = Sha256SessionTokenService()

        assert service.hash_token(TOKEN) == service.hash_token(TOKEN)

    def test_different_tokens_yield_different_hashes(self) -> None:
        service = Sha256SessionTokenService()

        assert service.hash_token(TOKEN) != service.hash_token(OTHER_TOKEN)
