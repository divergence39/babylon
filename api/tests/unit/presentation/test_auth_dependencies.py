import base64
import hashlib
import hmac
import uuid
from collections.abc import AsyncGenerator
from http import HTTPStatus
from types import SimpleNamespace
from typing import Annotated, cast

import pytest
from fastapi import Depends, FastAPI, Request
from httpx import ASGITransport, AsyncClient

from babylon.auth.application.authenticate_session import (
    AuthenticatedSessionDTO,
    AuthenticateSession,
    AuthenticateSessionQueryDTO,
)
from babylon.auth.domain.value_objects import AuthenticationKey, UsernameHash
from babylon.auth.presentation.dependencies import (
    get_authenticate_session_use_case,
    get_authenticated_session,
    get_authentication_verifier_deriver,
    get_fallback_salt_generator,
    get_username_indexer,
)
from babylon.shared.infrastructure.config import Settings
from tests.settings_environment import (
    AUTH_PEPPER,
    FALLBACK_SALT_KEY,
    USERNAME_PEPPER,
    set_settings_environment,
)

# Not the input of the test vectors of the adapters: an adapter that ignored its
# input could not match both.
KEY_BYTES = bytes(range(64, 96))
_STORED_HASH = base64.b64encode(bytes(range(32, 64))).decode()


def _request_with(settings: Settings) -> Request:
    """Build the minimal request the dependency reads: app.state.settings."""
    app = SimpleNamespace(state=SimpleNamespace(settings=settings))
    return cast(Request, SimpleNamespace(app=app))


@pytest.fixture
def settings(monkeypatch: pytest.MonkeyPatch) -> Settings:
    """Settings whose secrets all differ: wiring the wrong one changes the output."""
    set_settings_environment(monkeypatch)
    return Settings(_env_file=None)


class TestGetAuthenticationVerifierDeriver:
    def test_the_deriver_is_keyed_with_the_auth_pepper(
        self, settings: Settings
    ) -> None:
        expected = hmac.new(AUTH_PEPPER.encode(), KEY_BYTES, hashlib.sha256).digest()

        deriver = get_authentication_verifier_deriver(_request_with(settings))
        verifier = deriver.derive_verifier(
            AuthenticationKey(base64.b64encode(KEY_BYTES).decode())
        )

        assert base64.b64decode(verifier.value) == expected


class TestGetUsernameIndexer:
    def test_the_indexer_is_keyed_with_the_username_pepper(
        self, settings: Settings
    ) -> None:
        expected = hmac.new(
            USERNAME_PEPPER.encode(), KEY_BYTES, hashlib.sha256
        ).digest()

        indexer = get_username_indexer(_request_with(settings))
        index = indexer.compute_index(
            UsernameHash(base64.b64encode(KEY_BYTES).decode())
        )

        assert base64.b64decode(index.value) == expected


class TestGetFallbackSaltGenerator:
    def test_the_generator_is_keyed_with_the_fallback_salt_key(
        self, settings: Settings
    ) -> None:
        lookup_value = UsernameHash(base64.b64encode(KEY_BYTES).decode())
        # Unlike the other adapters, this one hashes the Base64 text.
        expected = hmac.new(
            FALLBACK_SALT_KEY.encode(), lookup_value.value.encode(), hashlib.sha256
        ).digest()

        generator = get_fallback_salt_generator(_request_with(settings))
        salt = generator.generate_fallback_salt(lookup_value)

        assert base64.b64decode(salt.value) == expected


class _RecordingUseCase:
    """Stands in for AuthenticateSession and records what the dependency passes."""

    def __init__(self) -> None:
        self.queries: list[AuthenticateSessionQueryDTO] = []

    async def __call__(
        self, query: AuthenticateSessionQueryDTO
    ) -> AuthenticatedSessionDTO:
        self.queries.append(query)
        return AuthenticatedSessionDTO(
            user_id=uuid.UUID(int=1), session_token_hash=_STORED_HASH
        )


class TestGetAuthenticatedSession:
    """The dependency extracts the bearer token; the use case gives the verdict."""

    @pytest.fixture
    def use_case(self) -> _RecordingUseCase:
        return _RecordingUseCase()

    @pytest.fixture
    async def client(self, use_case: _RecordingUseCase) -> AsyncGenerator[AsyncClient]:
        app = FastAPI()

        @app.get("/protected")
        def protected(
            session: Annotated[
                AuthenticatedSessionDTO, Depends(get_authenticated_session)
            ],
        ) -> dict[str, str]:
            return {"user_id": str(session.user_id)}

        app.dependency_overrides[get_authenticate_session_use_case] = lambda: cast(
            AuthenticateSession, use_case
        )
        async with AsyncClient(
            base_url="http://testserver", transport=ASGITransport(app=app)
        ) as client:
            yield client

    @pytest.mark.parametrize(
        "scheme", ["Bearer", "bearer", "BEARER"], ids=["canonical", "lower", "upper"]
    )
    async def test_the_token_of_a_bearer_header_is_passed_on_whatever_the_scheme_case(
        self, client: AsyncClient, use_case: _RecordingUseCase, scheme: str
    ) -> None:
        response = await client.get(
            "/protected", headers={"Authorization": f"{scheme} some-token"}
        )

        assert response.status_code == HTTPStatus.OK
        assert [query.session_token for query in use_case.queries] == ["some-token"]
