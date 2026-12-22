"""Properties shared by the cryptographic adapters.

Each adapter has its own computation, pinned by a test vector in its own file.
"""

import base64
from collections.abc import Callable

import pytest

from babylon.auth.domain.value_objects import (
    AuthenticationKey,
    SessionToken,
    UsernameHash,
)
from babylon.auth.infrastructure.crypto.hmac_authentication_verifier_deriver import (
    HmacAuthenticationVerifierDeriver,
)
from babylon.auth.infrastructure.crypto.hmac_fallback_salt_generator import (
    HmacFallbackSaltGenerator,
)
from babylon.auth.infrastructure.crypto.hmac_username_indexer import (
    HmacUsernameIndexer,
)
from babylon.auth.infrastructure.crypto.sha256_session_token_service import (
    Sha256SessionTokenService,
)

KEY = b"k" * 32
OTHER_KEY = b"o" * 32
INPUT = base64.b64encode(b"a" * 32).decode()
OTHER_INPUT = base64.b64encode(b"b" * 32).decode()


def _verifier(key: bytes, value: str) -> str:
    deriver = HmacAuthenticationVerifierDeriver(pepper=key)
    return deriver.derive_verifier(AuthenticationKey(value)).value


def _username_index(key: bytes, value: str) -> str:
    return HmacUsernameIndexer(pepper=key).compute_index(UsernameHash(value)).value


def _fallback_salt(key: bytes, value: str) -> str:
    generator = HmacFallbackSaltGenerator(key=key)
    return generator.generate_fallback_salt(UsernameHash(value)).value


def _session_token_hash(_key: bytes, value: str) -> str:
    """The only adapter without a key: a token is random, so it needs none."""
    return Sha256SessionTokenService().hash_token(SessionToken(value)).value


class TestCryptoAdapters:
    @pytest.mark.parametrize(
        "compute",
        [
            pytest.param(_verifier, id="authentication-verifier"),
            pytest.param(_username_index, id="username-index"),
            pytest.param(_fallback_salt, id="fallback-salt"),
            pytest.param(_session_token_hash, id="session-token-hash"),
        ],
    )
    def test_different_inputs_yield_different_outputs(
        self, compute: Callable[[bytes, str], str]
    ) -> None:
        """Otherwise a credential, a username or a session could pass for another."""
        assert compute(KEY, INPUT) != compute(KEY, OTHER_INPUT)

    @pytest.mark.parametrize(
        "compute",
        [
            pytest.param(_verifier, id="authentication-verifier"),
            pytest.param(_username_index, id="username-index"),
            pytest.param(_fallback_salt, id="fallback-salt"),
        ],
    )
    def test_different_keys_yield_different_outputs(
        self, compute: Callable[[bytes, str], str]
    ) -> None:
        """Otherwise the output could be computed without the secret of the server."""
        assert compute(KEY, INPUT) != compute(OTHER_KEY, INPUT)
