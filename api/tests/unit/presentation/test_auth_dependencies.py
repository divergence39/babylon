import base64
import hashlib
import hmac
from types import SimpleNamespace
from typing import cast

import pytest
from fastapi import Request

from babylon.auth.domain.value_objects import AuthenticationKey, UsernameHash
from babylon.auth.presentation.dependencies import (
    get_authentication_verifier_deriver,
    get_username_indexer,
)
from babylon.shared.infrastructure.config import Settings

AUTH_PEPPER = "auth-pepper-" + "p" * 30
USERNAME_PEPPER = "username-pepper-" + "u" * 30
FALLBACK_SALT_KEY = "fallback-salt-key-" + "k" * 30
KEY_BYTES = bytes(range(32))


def _request_with(settings: Settings) -> Request:
    """Build the minimal request the dependency reads: app.state.settings."""
    app = SimpleNamespace(state=SimpleNamespace(settings=settings))
    return cast(Request, SimpleNamespace(app=app))


class TestGetAuthenticationVerifierDeriver:
    def test_the_deriver_is_keyed_with_the_auth_pepper(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Distinct secrets: wiring the wrong one would change the verifier.
        monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://u:p@localhost/db")
        monkeypatch.setenv("FALLBACK_SALT_KEY", FALLBACK_SALT_KEY)
        monkeypatch.setenv("AUTH_PEPPER", AUTH_PEPPER)
        monkeypatch.setenv("USERNAME_PEPPER", USERNAME_PEPPER)
        settings = Settings(_env_file=None)
        expected = hmac.new(AUTH_PEPPER.encode(), KEY_BYTES, hashlib.sha256).digest()

        deriver = get_authentication_verifier_deriver(_request_with(settings))
        verifier = deriver.derive_verifier(
            AuthenticationKey(base64.b64encode(KEY_BYTES).decode())
        )

        assert base64.b64decode(verifier.value) == expected


class TestGetUsernameIndexer:
    def test_the_indexer_is_keyed_with_the_username_pepper(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Distinct secrets: wiring the wrong one would change the index.
        monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://u:p@localhost/db")
        monkeypatch.setenv("FALLBACK_SALT_KEY", FALLBACK_SALT_KEY)
        monkeypatch.setenv("AUTH_PEPPER", AUTH_PEPPER)
        monkeypatch.setenv("USERNAME_PEPPER", USERNAME_PEPPER)
        settings = Settings(_env_file=None)
        expected = hmac.new(
            USERNAME_PEPPER.encode(), KEY_BYTES, hashlib.sha256
        ).digest()

        indexer = get_username_indexer(_request_with(settings))
        index = indexer.compute_index(
            UsernameHash(base64.b64encode(KEY_BYTES).decode())
        )

        assert base64.b64decode(index.value) == expected
