import base64
import logging
import socket
from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from http import HTTPStatus
from typing import Any, NamedTuple, cast
from uuid import UUID

import pytest
from httpx import ASGITransport, AsyncClient, Response
from sqlalchemy import URL, make_url, select, update
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from babylon.auth.domain.entities import (
    User,
)
from babylon.auth.domain.value_objects import (
    SessionToken,
    UserId,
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
from babylon.auth.infrastructure.database.models import SessionModel, UserModel
from babylon.auth.infrastructure.database.repositories import (
    SqlAlchemySessionRepository,
    SqlAlchemyUserRepository,
)
from babylon.auth.infrastructure.database.uow import SqlAlchemyUnitOfWork
from babylon.auth.presentation.dependencies import (
    get_authentication_verifier_deriver,
    get_clock,
    get_fallback_salt_generator,
    get_uow,
    get_username_indexer,
)
from babylon.auth.presentation.error_details import AUTH_ERROR_DETAILS
from babylon.auth.presentation.schemas import (
    LoginOptionsRequest,
    LoginOptionsResponse,
    LoginRequest,
    RegisterUserRequest,
)
from babylon.main import app
from babylon.shared.infrastructure.database.exceptions import DatabaseUnavailableError
from tests.fake_clock import FakeClock

from .factories import (
    DEFAULT_AUTHENTICATION_KEY,
    EXISTING_USER_LOOKUP_VALUE,
    NEW_AUTHENTICATION_KEY,
    NEW_SALT,
    OTHER_USER_ID,
    TEST_AUTH_PEPPER,
    TEST_USERNAME_PEPPER,
    UserFactory,
    compute_test_username_index,
    derive_test_verifier,
    sensitive_values,
)
from .persistence import store_session_with_token, store_user

UNKNOWN_USERNAME_HASH = "a" * 42 + "A="
OTHER_UNKNOWN_USERNAME_HASH = "b" * 42 + "A="
# Sent by the user that a test registers through the API.
NEW_USERNAME_HASH = "c" * 42 + "A="
# Sent by a second user, stored next to the existing one.
OTHER_USER_LOOKUP_VALUE = "d" * 42 + "A="
TEST_FALLBACK_SALT_KEY = b"k" * 32
OTHER_AUTHENTICATION_KEY = base64.b64encode(b"O" * 32).decode()
# The same 32 bytes as DEFAULT_AUTHENTICATION_KEY, with the unused bits of the
# last Base64 character set: well-formed but not canonical.
NON_CANONICAL_AUTHENTICATION_KEY = DEFAULT_AUTHENTICATION_KEY[:-2] + "t="
# Well-formed apart from their size: only a length limit can reject them.
VALID_SALT = base64.b64encode(b"a" * 32).decode()
OVERSIZED_SALT = "a" * 10_000
OVERSIZED_AUTHENTICATION_KEY = "A" * 10_000
_DRIVER_MESSAGE = "Connect call failed"
# Well-formed Base64 of 32 bytes whose last character has the unused bits set.
NON_CANONICAL_SESSION_TOKEN = "A" * 42 + "B="
WRONG_SCHEME_HEADER = {"Authorization": "Basic dXNlcjpwYXNz"}
# Canonical, but no test ever stores a session under it.
UNSTORED_SESSION_TOKEN = base64.b64encode(b"u" * 32).decode()


@asynccontextmanager
async def _api_client(
    session_factory: Callable[[], AsyncSession], *, raise_app_exceptions: bool = True
) -> AsyncGenerator[AsyncClient]:
    """Open a client of the application, storing through the given sessions.

    The dependencies that need the lifespan, which ASGITransport skips, are
    replaced while the client is open.
    """
    app.dependency_overrides[get_uow] = lambda: SqlAlchemyUnitOfWork(
        session_factory=session_factory
    )
    app.dependency_overrides[get_fallback_salt_generator] = lambda: (
        HmacFallbackSaltGenerator(key=TEST_FALLBACK_SALT_KEY)
    )
    app.dependency_overrides[get_authentication_verifier_deriver] = lambda: (
        HmacAuthenticationVerifierDeriver(pepper=TEST_AUTH_PEPPER)
    )
    app.dependency_overrides[get_username_indexer] = lambda: HmacUsernameIndexer(
        pepper=TEST_USERNAME_PEPPER
    )
    transport = ASGITransport(app=app, raise_app_exceptions=raise_app_exceptions)
    try:
        async with AsyncClient(
            transport=transport, base_url="http://testserver"
        ) as api_client:
            yield api_client
    finally:
        app.dependency_overrides.clear()


@pytest.fixture
async def client(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncGenerator[AsyncClient]:
    """Provide a function-scoped FastAPI TestClient for the test application."""
    async with _api_client(session_factory) as test_client:
        yield test_client


@pytest.fixture
async def non_raising_client(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncGenerator[AsyncClient]:
    """Provide a client that returns the 500 response instead of re-raising.

    Starlette re-raises unhandled exceptions after sending the 500 response, which
    the default ASGITransport would propagate into the test.
    """
    async with _api_client(session_factory, raise_app_exceptions=False) as test_client:
        yield test_client


def _on_a_closed_port(url: URL) -> URL:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    return url.set(host="127.0.0.1", port=port)


def _with_a_wrong_password(url: URL) -> URL:
    return url.set(password=f"not-{url.password}")


class _UnreachableDatabaseSession:
    """Session stand-in for a database that refuses every connection."""

    def add(self, _instance: object) -> None:
        """Accept the instance: adding to a session never touches the network."""

    async def get(self, *_args: Any, **_kwargs: Any) -> None:
        raise _connection_refused()

    async def execute(self, *_args: Any, **_kwargs: Any) -> None:
        raise _connection_refused()

    async def flush(self) -> None:
        raise _connection_refused()

    async def commit(self) -> None:
        raise _connection_refused()

    async def rollback(self) -> None:
        """Rolling back a session that never connected succeeds.

        Failing here would hide a repository that does not translate its own
        error: leaving the unit of work would replace it with a translated one.
        """

    async def close(self) -> None:
        """Closing a session that never connected is a no-op."""

    def __getattr__(self, name: str) -> Any:
        # Fail loudly if the repository starts using a session method this
        # stand-in does not simulate, instead of surfacing a misleading 500.
        message = f"_UnreachableDatabaseSession does not simulate session.{name}"
        raise AssertionError(message)


def _connection_refused() -> ConnectionRefusedError:
    # Unwrapped, as the asyncpg dialect lets a failed connection attempt through.
    return ConnectionRefusedError(_DRIVER_MESSAGE)


async def _commit_competing_write(
    session_factory: async_sessionmaker[AsyncSession], user_id: UUID
) -> None:
    """Bump the user version from another session, as a concurrent request would."""
    async with session_factory() as competing_session:
        await competing_session.execute(
            update(UserModel)
            .where(UserModel.id == user_id)
            .values(version=UserModel.version + 1)
        )
        await competing_session.commit()


@pytest.fixture
async def unreachable_database_client() -> AsyncGenerator[AsyncClient]:
    """Provide a client whose unit of work cannot reach the database."""
    async with _api_client(
        lambda: cast(AsyncSession, _UnreachableDatabaseSession())
    ) as test_client:
        yield test_client


@pytest.fixture
def clock() -> FakeClock:
    """Provide the clock the API reads, starting at the current instant.

    Starting at the real time keeps tests that seed sessions relative to it valid;
    a test that needs another instant moves the clock forward explicitly.
    """
    fake_clock = FakeClock(datetime.now(UTC))
    app.dependency_overrides[get_clock] = lambda: fake_clock
    return fake_clock


@pytest.fixture
def create_registered_user(
    uow: SqlAlchemyUnitOfWork,
) -> Callable[..., Awaitable[User]]:
    """Provide an async factory to persist customized Users in the test DB.

    Unless overridden, the user is stored under the index of
    EXISTING_USER_LOOKUP_VALUE, as if it had registered through the API.
    """

    async def _create(**overrides: Any) -> User:
        overrides.setdefault(
            "username_index", compute_test_username_index(EXISTING_USER_LOOKUP_VALUE)
        )
        user = UserFactory.build(**overrides)
        await store_user(uow, user)
        return user

    return _create


def _valid_register_payload(**overrides: Any) -> dict[str, Any]:
    """Provide a valid payload for registering a user."""
    return {
        "username_hash": NEW_USERNAME_HASH,
        "authentication_key": DEFAULT_AUTHENTICATION_KEY,
        "salt": VALID_SALT,
        "kdf_memory_kb": 65536,
        "kdf_iterations": 10,
        "kdf_parallelism": 8,
        **overrides,
    }


def _valid_rotate_payload(**overrides: Any) -> dict[str, Any]:
    """Provide a valid payload for rotating user credentials."""
    return {
        "current_authentication_key": DEFAULT_AUTHENTICATION_KEY,
        "new_authentication_key": NEW_AUTHENTICATION_KEY,
        "new_salt": NEW_SALT,
        "new_kdf_memory_kb": 65536,
        "new_kdf_iterations": 10,
        "new_kdf_parallelism": 4,
        **overrides,
    }


async def _post_login_options(client: AsyncClient, username_hash: str) -> Response:
    return await client.post(
        "/auth/login-options",
        json=LoginOptionsRequest(username_hash=username_hash).model_dump(mode="json"),
    )


async def _post_login(
    client: AsyncClient, username_hash: str, authentication_key: str
) -> Response:
    return await client.post(
        "/auth/login",
        json=LoginRequest(
            username_hash=username_hash, authentication_key=authentication_key
        ).model_dump(mode="json"),
    )


async def _read_stored_verifier(db_session: AsyncSession, lookup_value: str) -> str:
    """Read the verifier column as a database dump would expose it."""
    result = await db_session.execute(
        select(UserModel.authentication_verifier).where(
            UserModel.username_index == compute_test_username_index(lookup_value).value
        )
    )
    return result.scalar_one()


class TestGetLoginOptions:
    """Integration tests for the /auth/login-options endpoint."""

    async def test_get_login_options(
        self,
        client: AsyncClient,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        """Test the /auth/login-options endpoint."""

        existing_user = await create_registered_user()

        response = await _post_login_options(client, EXISTING_USER_LOOKUP_VALUE)

        assert response.status_code == HTTPStatus.OK
        body = response.json()
        assert (
            body
            == LoginOptionsResponse(
                salt=existing_user.salt.value,
                kdf_memory_kb=existing_user.kdf_configuration.memory_kb,
                kdf_iterations=existing_user.kdf_configuration.iterations,
                kdf_parallelism=existing_user.kdf_configuration.parallelism,
            ).model_dump()
        )

    async def test_unknown_user_options_are_indistinguishable_from_real_ones(
        self,
        client: AsyncClient,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        """An observer must not be able to tell real and decoy responses apart."""
        await create_registered_user()

        real = await _post_login_options(client, EXISTING_USER_LOOKUP_VALUE)
        decoy = await _post_login_options(client, UNKNOWN_USERNAME_HASH)

        assert real.status_code == decoy.status_code == HTTPStatus.OK
        real_body, decoy_body = real.json(), decoy.json()
        assert real_body.keys() == decoy_body.keys()
        assert len(real_body["salt"]) == len(decoy_body["salt"])
        for body in (real_body, decoy_body):
            assert len(base64.b64decode(body["salt"], validate=True)) == 32
        kdf_fields = ("kdf_memory_kb", "kdf_iterations", "kdf_parallelism")
        assert [real_body[field] for field in kdf_fields] == [
            decoy_body[field] for field in kdf_fields
        ]

    async def test_unknown_user_gets_the_same_salt_on_every_request(
        self, client: AsyncClient
    ) -> None:
        first = await _post_login_options(client, UNKNOWN_USERNAME_HASH)
        second = await _post_login_options(client, UNKNOWN_USERNAME_HASH)

        assert first.json()["salt"] == second.json()["salt"]

    async def test_different_unknown_users_get_different_salts(
        self, client: AsyncClient
    ) -> None:
        first = await _post_login_options(client, UNKNOWN_USERNAME_HASH)
        second = await _post_login_options(client, OTHER_UNKNOWN_USERNAME_HASH)

        assert first.json()["salt"] != second.json()["salt"]

    @pytest.mark.parametrize(
        "invalid_request_data",
        [
            pytest.param({}, id="empty-body"),
            pytest.param({"username_hash": ""}, id="username-hash-empty"),
            pytest.param({"username_hash": 12345}, id="username-hash-not-a-string"),
        ],
    )
    async def test_get_login_options_with_invalid_request(
        self, client: AsyncClient, invalid_request_data: dict[str, Any]
    ) -> None:
        """Test the /auth/login-options endpoint with an invalid request."""

        response = await client.post("/auth/login-options", json=invalid_request_data)

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert response.json()["code"] == "VALIDATION_ERROR"


class TestLogin:
    """Integration tests for the /auth/login endpoint."""

    async def test_login_with_valid_credentials(
        self,
        client: AsyncClient,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        """Test the /auth/login endpoint with valid credentials."""

        await create_registered_user()

        response = await _post_login(
            client, EXISTING_USER_LOOKUP_VALUE, DEFAULT_AUTHENTICATION_KEY
        )

        assert response.status_code == HTTPStatus.OK
        assert response.json().keys() == {"session_token"}
        assert response.headers["Cache-Control"] == "no-store"
        token = response.json()["session_token"]
        token_bytes = base64.b64decode(token, validate=True)
        assert len(token_bytes) == 32
        assert base64.b64encode(token_bytes).decode() == token

    async def test_an_unknown_user_and_a_wrong_key_get_the_same_rejection(
        self,
        client: AsyncClient,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        """Any difference would tell an attacker which usernames exist."""
        await create_registered_user()

        wrong_key = await _post_login(
            client, EXISTING_USER_LOOKUP_VALUE, OTHER_AUTHENTICATION_KEY
        )
        unknown_user = await _post_login(
            client, UNKNOWN_USERNAME_HASH, OTHER_AUTHENTICATION_KEY
        )

        assert wrong_key.status_code == HTTPStatus.UNAUTHORIZED
        assert wrong_key.json()["code"] == "INVALID_CREDENTIALS"
        assert wrong_key.headers["WWW-Authenticate"] == "Bearer"
        assert unknown_user.status_code == wrong_key.status_code
        assert unknown_user.content == wrong_key.content
        assert unknown_user.headers == wrong_key.headers

    async def test_a_verifier_read_from_the_database_is_rejected(
        self,
        client: AsyncClient,
        db_session: AsyncSession,
    ) -> None:
        """Issue #32: a database dump must not be enough to log in (pass-the-hash)."""
        payload = _valid_register_payload()
        registration = await client.post("/users", json=payload)
        assert registration.status_code == HTTPStatus.CREATED
        stored_verifier = await _read_stored_verifier(
            db_session, payload["username_hash"]
        )

        response = await _post_login(client, payload["username_hash"], stored_verifier)

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert response.json()["code"] == "INVALID_CREDENTIALS"

    @pytest.mark.parametrize(
        "invalid_request_data",
        [
            pytest.param({}, id="empty-body"),
            pytest.param(
                {
                    "username_hash": "",
                    "authentication_key": DEFAULT_AUTHENTICATION_KEY,
                },
                id="username-hash-empty",
            ),
            pytest.param(
                {"username_hash": UNKNOWN_USERNAME_HASH, "authentication_key": ""},
                id="key-empty",
            ),
            pytest.param(
                {
                    "username_hash": UNKNOWN_USERNAME_HASH,
                    "authentication_key": OVERSIZED_AUTHENTICATION_KEY,
                },
                id="key-oversized",
            ),
            pytest.param(
                {
                    "username_hash": UNKNOWN_USERNAME_HASH,
                    "authentication_key": NON_CANONICAL_AUTHENTICATION_KEY,
                },
                id="key-non-canonical",
            ),
        ],
    )
    async def test_login_with_invalid_request(
        self, client: AsyncClient, invalid_request_data: dict[str, Any]
    ) -> None:

        response = await client.post("/auth/login", json=invalid_request_data)

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert response.json()["code"] == "VALIDATION_ERROR"


async def _stored_sessions(db_session: AsyncSession) -> list[SessionModel]:
    result = await db_session.execute(select(SessionModel))
    return list(result.scalars())


class TestLoginSession:
    """Logging in opens a session whose token the client holds and the server hashes."""

    async def test_the_database_holds_only_the_hash_of_the_returned_token(
        self,
        client: AsyncClient,
        db_session: AsyncSession,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        existing_user = await create_registered_user()

        response = await _post_login(
            client, EXISTING_USER_LOOKUP_VALUE, DEFAULT_AUTHENTICATION_KEY
        )

        token = response.json()["session_token"]
        (stored,) = await _stored_sessions(db_session)
        assert stored.user_id == existing_user.id.value
        assert stored.token_hash == _hash_of(token)
        row_values = (stored.token_hash, str(stored.user_id), str(stored.issued_at))
        assert all(token not in value for value in row_values)

    @pytest.mark.parametrize(
        ("lookup_value", "authentication_key"),
        [
            pytest.param(
                EXISTING_USER_LOOKUP_VALUE, OTHER_AUTHENTICATION_KEY, id="wrong-key"
            ),
            pytest.param(
                UNKNOWN_USERNAME_HASH, DEFAULT_AUTHENTICATION_KEY, id="unknown-user"
            ),
        ],
    )
    async def test_a_rejected_login_opens_no_session(
        self,
        client: AsyncClient,
        db_session: AsyncSession,
        create_registered_user: Callable[..., Awaitable[User]],
        lookup_value: str,
        authentication_key: str,
    ) -> None:
        await create_registered_user()

        response = await _post_login(client, lookup_value, authentication_key)

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert await _stored_sessions(db_session) == []


class TestRegisterUser:
    """Integration tests for the /users endpoint."""

    async def test_register_user_with_valid_data(
        self,
        client: AsyncClient,
    ) -> None:
        """Test the /users endpoint with valid data."""

        request_data = RegisterUserRequest(**_valid_register_payload())

        response = await client.post(
            "/users", json=request_data.model_dump(mode="json")
        )

        assert response.status_code == HTTPStatus.CREATED
        login = await _post_login(
            client, request_data.username_hash, request_data.authentication_key
        )
        assert login.status_code == HTTPStatus.OK
        assert "session_token" in login.json()
        options = await _post_login_options(client, request_data.username_hash)
        assert options.json() == LoginOptionsResponse(
            salt=request_data.salt,
            kdf_memory_kb=request_data.kdf_memory_kb,
            kdf_iterations=request_data.kdf_iterations,
            kdf_parallelism=request_data.kdf_parallelism,
        ).model_dump(mode="json")

    async def test_registration_returns_the_id_of_the_stored_user(
        self, client: AsyncClient, db_session: AsyncSession
    ) -> None:
        response = await client.post("/users", json=_valid_register_payload())

        assert response.status_code == HTTPStatus.CREATED
        stored_id = (await db_session.scalars(select(UserModel.id))).one()
        assert response.json() == {"user_id": str(stored_id)}

    async def test_register_user_accepts_the_maximum_kdf_parameters(
        self, client: AsyncClient
    ) -> None:
        payload = _valid_register_payload(
            kdf_memory_kb=1_048_576, kdf_iterations=10, kdf_parallelism=16
        )

        response = await client.post("/users", json=payload)

        assert response.status_code == HTTPStatus.CREATED

    async def test_second_registration_with_the_same_lookup_value_conflicts(
        self, client: AsyncClient
    ) -> None:
        payload = _valid_register_payload(username_hash=EXISTING_USER_LOOKUP_VALUE)

        first = await client.post("/users", json=payload)
        second = await client.post("/users", json=payload)

        assert first.status_code == HTTPStatus.CREATED
        assert second.status_code == HTTPStatus.CONFLICT
        assert second.json()["code"] == "USER_ALREADY_EXISTS"

    async def test_stored_value_is_the_peppered_verifier_and_not_the_key(
        self,
        client: AsyncClient,
        db_session: AsyncSession,
    ) -> None:
        payload = _valid_register_payload()

        response = await client.post("/users", json=payload)

        assert response.status_code == HTTPStatus.CREATED
        stored_verifier = await _read_stored_verifier(
            db_session, payload["username_hash"]
        )
        assert stored_verifier != payload["authentication_key"]
        expected = derive_test_verifier(payload["authentication_key"])
        assert stored_verifier == expected.value

    @pytest.mark.parametrize(
        "invalid_request_data",
        [
            pytest.param({}, id="empty-body"),
            pytest.param(
                _valid_register_payload(username_hash=""), id="username-hash-empty"
            ),
            pytest.param(
                _valid_register_payload(authentication_key=""), id="key-empty"
            ),
            pytest.param(
                _valid_register_payload(
                    authentication_key=NON_CANONICAL_AUTHENTICATION_KEY
                ),
                id="key-non-canonical",
            ),
            pytest.param(_valid_register_payload(salt=""), id="salt-empty"),
            pytest.param(
                _valid_register_payload(salt=OVERSIZED_SALT), id="salt-oversized"
            ),
            pytest.param(
                _valid_register_payload(salt=VALID_SALT[:-1]), id="salt-missing-padding"
            ),
            pytest.param(
                _valid_register_payload(salt=VALID_SALT + "A"),
                id="salt-extra-character",
            ),
            pytest.param(
                _valid_register_payload(salt=base64.b64encode(b"a" * 31).decode()),
                id="salt-31-bytes",
            ),
            pytest.param(
                _valid_register_payload(salt=base64.b64encode(b"a" * 33).decode()),
                id="salt-33-bytes",
            ),
            pytest.param(
                _valid_register_payload(salt=VALID_SALT[:-2] + "9="),
                id="salt-non-canonical",
            ),
            pytest.param(
                _valid_register_payload(
                    authentication_key=OVERSIZED_AUTHENTICATION_KEY
                ),
                id="key-oversized",
            ),
            pytest.param(
                _valid_register_payload(kdf_memory_kb=-1), id="memory-negative"
            ),
            pytest.param(_valid_register_payload(kdf_memory_kb=0), id="memory-zero"),
            pytest.param(
                _valid_register_payload(kdf_memory_kb=65_535), id="memory-below-minimum"
            ),
            pytest.param(
                _valid_register_payload(kdf_memory_kb=1_048_577),
                id="memory-above-maximum",
            ),
            pytest.param(
                _valid_register_payload(kdf_iterations=-1), id="iterations-negative"
            ),
            pytest.param(
                _valid_register_payload(kdf_iterations=0), id="iterations-zero"
            ),
            pytest.param(
                _valid_register_payload(kdf_iterations=2), id="iterations-below-minimum"
            ),
            pytest.param(
                _valid_register_payload(kdf_iterations=11),
                id="iterations-above-maximum",
            ),
            pytest.param(
                _valid_register_payload(kdf_parallelism=-1), id="parallelism-negative"
            ),
            pytest.param(
                _valid_register_payload(kdf_parallelism=0), id="parallelism-zero"
            ),
        ],
    )
    async def test_register_user_with_invalid_request(
        self,
        client: AsyncClient,
        invalid_request_data: dict[str, Any],
    ) -> None:
        """Test the /users endpoint with an invalid request."""

        response = await client.post("/users", json=invalid_request_data)

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert response.json()["code"] == "VALIDATION_ERROR"


class AuthenticatedUser(NamedTuple):
    """A registered user with an open session, as a client that logged in."""

    user: User
    token: str
    headers: dict[str, str]


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _hash_of(token: str) -> str:
    return Sha256SessionTokenService().hash_token(SessionToken(token)).value


@pytest.fixture
async def authenticated_user(
    client: AsyncClient,
    create_registered_user: Callable[..., Awaitable[User]],
    clock: FakeClock,  # noqa: ARG001
) -> AuthenticatedUser:
    """Provide a registered user who logged in through the real endpoint.

    It requests the clock only to install it first, so that the login is always
    stamped by the clock the test controls, whatever the order of the test's
    parameters.
    """
    user = await create_registered_user()
    login = await _post_login(
        client, EXISTING_USER_LOOKUP_VALUE, DEFAULT_AUTHENTICATION_KEY
    )
    token = login.json()["session_token"]
    return AuthenticatedUser(user=user, token=token, headers=_bearer(token))


async def _put_rotation(
    client: AsyncClient, headers: dict[str, str], **overrides: Any
) -> Response:
    return await client.put(
        "/users/me/credentials",
        json=_valid_rotate_payload(**overrides),
        headers=headers,
    )


async def _stored_token_hashes(db_session: AsyncSession) -> set[str]:
    result = await db_session.scalars(select(SessionModel.token_hash))
    return set(result)


async def _delete_session(client: AsyncClient, headers: dict[str, str]) -> Response:
    return await client.delete("/auth/session", headers=headers)


# The endpoints that require a session: they must all reject a bad one alike.
_SessionEndpoint = Callable[[AsyncClient, dict[str, str]], Awaitable[Response]]
_SESSION_ENDPOINTS = [
    pytest.param(_put_rotation, id="rotation"),
    pytest.param(_delete_session, id="logout"),
]

_RejectedSessionSetup = Callable[
    [AsyncClient, SqlAlchemyUnitOfWork, AuthenticatedUser],
    Awaitable[dict[str, str]],
]


def _sends(headers: dict[str, str]) -> _RejectedSessionSetup:
    """Reject by presenting these headers as they are."""

    async def setup(
        _client: AsyncClient,
        _uow: SqlAlchemyUnitOfWork,
        _authenticated_user: AuthenticatedUser,
    ) -> dict[str, str]:
        return headers

    return setup


def _sends_a_stored_session(
    *, issued_ago: timedelta, last_used_ago: timedelta
) -> _RejectedSessionSetup:
    """Reject by presenting the token of a stored session that has expired."""

    async def setup(
        _client: AsyncClient,
        uow: SqlAlchemyUnitOfWork,
        authenticated_user: AuthenticatedUser,
    ) -> dict[str, str]:
        now = datetime.now(UTC)
        token, _ = await store_session_with_token(
            uow,
            authenticated_user.user,
            issued_at=now - issued_ago,
            last_used_at=now - last_used_ago,
        )
        return _bearer(token.value)

    return setup


async def _sends_a_revoked_session(
    client: AsyncClient,
    _uow: SqlAlchemyUnitOfWork,
    authenticated_user: AuthenticatedUser,
) -> dict[str, str]:
    """Reject by presenting the token of a session that logged out."""
    await _delete_session(client, authenticated_user.headers)
    return authenticated_user.headers


_REJECTED_SESSION_CASES = [
    pytest.param(_sends({}), id="no-header"),
    pytest.param(_sends(WRONG_SCHEME_HEADER), id="basic-scheme"),
    pytest.param(_sends({"Authorization": "Bearer"}), id="bearer-without-value"),
    pytest.param(_sends({"Authorization": "Bearer "}), id="bearer-with-blank-value"),
    pytest.param(_sends(_bearer("not-a-token")), id="malformed-token"),
    pytest.param(
        _sends(_bearer(NON_CANONICAL_SESSION_TOKEN)), id="non-canonical-token"
    ),
    pytest.param(_sends(_bearer(UNSTORED_SESSION_TOKEN)), id="unknown-token"),
    pytest.param(
        _sends_a_stored_session(
            issued_ago=timedelta(hours=1), last_used_ago=timedelta(minutes=16)
        ),
        id="idle-expired-session",
    ),
    pytest.param(
        _sends_a_stored_session(
            issued_ago=timedelta(hours=5), last_used_ago=timedelta(seconds=10)
        ),
        id="absolute-expired-session",
    ),
    pytest.param(_sends_a_revoked_session, id="revoked-session"),
]


class TestSessionRejection:
    """Every endpoint that requires a session refuses a bad one the same way."""

    @pytest.mark.parametrize("send_request", _SESSION_ENDPOINTS)
    @pytest.mark.parametrize("prepare_headers", _REJECTED_SESSION_CASES)
    async def test_a_request_without_a_valid_session_is_rejected_uniformly(
        self,
        client: AsyncClient,
        uow: SqlAlchemyUnitOfWork,
        authenticated_user: AuthenticatedUser,
        send_request: _SessionEndpoint,
        prepare_headers: _RejectedSessionSetup,
    ) -> None:
        headers = await prepare_headers(client, uow, authenticated_user)

        response = await send_request(client, headers)

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert response.json() == {
            "code": "INVALID_SESSION",
            "detail": AUTH_ERROR_DETAILS["INVALID_SESSION"],
        }
        assert response.headers["WWW-Authenticate"] == "Bearer"


class TestRotateCredentials:
    """Integration tests for the /users/me/credentials endpoint."""

    async def test_rotation_with_a_valid_session_stores_the_new_credentials(
        self, client: AsyncClient, authenticated_user: AuthenticatedUser
    ) -> None:
        payload = _valid_rotate_payload()

        response = await _put_rotation(client, authenticated_user.headers, **payload)

        assert response.status_code == HTTPStatus.NO_CONTENT
        old_login = await _post_login(
            client, EXISTING_USER_LOOKUP_VALUE, payload["current_authentication_key"]
        )
        new_login = await _post_login(
            client, EXISTING_USER_LOOKUP_VALUE, payload["new_authentication_key"]
        )
        assert old_login.status_code == HTTPStatus.UNAUTHORIZED
        assert new_login.status_code == HTTPStatus.OK
        assert "session_token" in new_login.json()
        options = await _post_login_options(client, EXISTING_USER_LOOKUP_VALUE)
        assert options.json() == LoginOptionsResponse(
            salt=payload["new_salt"],
            kdf_memory_kb=payload["new_kdf_memory_kb"],
            kdf_iterations=payload["new_kdf_iterations"],
            kdf_parallelism=payload["new_kdf_parallelism"],
        ).model_dump(mode="json")

    async def test_rotation_revokes_every_session_of_the_user_and_only_theirs(
        self,
        client: AsyncClient,
        uow: SqlAlchemyUnitOfWork,
        db_session: AsyncSession,
        authenticated_user: AuthenticatedUser,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        other_user = await create_registered_user(
            user_id=OTHER_USER_ID,
            username_index=compute_test_username_index(OTHER_USER_LOOKUP_VALUE).value,
        )
        now = datetime.now(UTC)
        _, other_session = await store_session_with_token(
            uow, other_user, issued_at=now
        )
        for _ in range(2):
            await store_session_with_token(uow, authenticated_user.user, issued_at=now)

        response = await _put_rotation(client, authenticated_user.headers)

        assert response.status_code == HTTPStatus.NO_CONTENT
        assert await _stored_token_hashes(db_session) == {
            other_session.token_hash.value
        }

    async def test_a_user_id_in_the_body_does_not_rotate_another_users_credentials(
        self,
        client: AsyncClient,
        authenticated_user: AuthenticatedUser,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        other_user = await create_registered_user(
            user_id=OTHER_USER_ID,
            username_index=compute_test_username_index(OTHER_USER_LOOKUP_VALUE).value,
        )

        response = await _put_rotation(
            client, authenticated_user.headers, user_id=str(other_user.id.value)
        )

        assert response.status_code == HTTPStatus.NO_CONTENT
        other_login = await _post_login(
            client, OTHER_USER_LOOKUP_VALUE, DEFAULT_AUTHENTICATION_KEY
        )
        assert other_login.status_code == HTTPStatus.OK

    async def test_rotation_accepts_the_maximum_kdf_parameters(
        self, client: AsyncClient, authenticated_user: AuthenticatedUser
    ) -> None:
        response = await _put_rotation(
            client,
            authenticated_user.headers,
            new_kdf_memory_kb=1_048_576,
            new_kdf_iterations=10,
            new_kdf_parallelism=16,
        )

        assert response.status_code == HTTPStatus.NO_CONTENT

    async def test_a_wrong_current_key_is_rejected_and_keeps_every_session(
        self,
        client: AsyncClient,
        uow: SqlAlchemyUnitOfWork,
        db_session: AsyncSession,
        authenticated_user: AuthenticatedUser,
    ) -> None:
        _, other_session = await store_session_with_token(
            uow, authenticated_user.user, issued_at=datetime.now(UTC)
        )

        response = await _put_rotation(
            client,
            authenticated_user.headers,
            current_authentication_key=OTHER_AUTHENTICATION_KEY,
        )

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert response.json()["code"] == "INVALID_CREDENTIALS"
        assert response.headers["WWW-Authenticate"] == "Bearer"
        assert await _stored_token_hashes(db_session) == {
            _hash_of(authenticated_user.token),
            other_session.token_hash.value,
        }
        retry = await _put_rotation(client, authenticated_user.headers)
        assert retry.status_code == HTTPStatus.NO_CONTENT

    async def test_a_failed_revocation_keeps_the_old_credentials_and_every_session(
        self,
        client: AsyncClient,
        db_session: AsyncSession,
        authenticated_user: AuthenticatedUser,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        async def fail_to_revoke(
            _repository: SqlAlchemySessionRepository, _user_id: UserId
        ) -> None:
            raise DatabaseUnavailableError() from _connection_refused()

        monkeypatch.setattr(
            SqlAlchemySessionRepository, "delete_all_of_user", fail_to_revoke
        )

        response = await _put_rotation(client, authenticated_user.headers)

        assert response.status_code == HTTPStatus.SERVICE_UNAVAILABLE
        assert await _stored_token_hashes(db_session) == {
            _hash_of(authenticated_user.token)
        }
        old_login = await _post_login(
            client, EXISTING_USER_LOOKUP_VALUE, DEFAULT_AUTHENTICATION_KEY
        )
        new_login = await _post_login(
            client, EXISTING_USER_LOOKUP_VALUE, NEW_AUTHENTICATION_KEY
        )
        assert old_login.status_code == HTTPStatus.OK
        assert new_login.status_code == HTTPStatus.UNAUTHORIZED

    async def test_a_verifier_read_from_the_database_cannot_rotate_credentials(
        self,
        client: AsyncClient,
        db_session: AsyncSession,
        authenticated_user: AuthenticatedUser,
    ) -> None:
        """Issue #32: a database dump must not allow taking over an account."""
        stored_verifier = await _read_stored_verifier(
            db_session, EXISTING_USER_LOOKUP_VALUE
        )

        response = await _put_rotation(
            client,
            authenticated_user.headers,
            current_authentication_key=stored_verifier,
        )

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert response.json()["code"] == "INVALID_CREDENTIALS"

    async def test_a_rotation_recording_a_use_revokes_every_session(
        self,
        client: AsyncClient,
        db_session: AsyncSession,
        clock: FakeClock,
        authenticated_user: AuthenticatedUser,
    ) -> None:
        # Past the recording interval, so the request records a use before it
        # rotates, in the same unit of work.
        clock.advance(timedelta(minutes=2))

        response = await _put_rotation(client, authenticated_user.headers)

        assert response.status_code == HTTPStatus.NO_CONTENT
        assert await _stored_token_hashes(db_session) == set()

    @pytest.mark.usefixtures("authenticated_user")
    @pytest.mark.parametrize(
        "headers",
        [
            pytest.param({}, id="no-header"),
            pytest.param(WRONG_SCHEME_HEADER, id="basic-scheme"),
        ],
    )
    async def test_a_rejected_request_does_not_rotate_the_credentials(
        self, client: AsyncClient, headers: dict[str, str]
    ) -> None:
        response = await _put_rotation(client, headers)

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        login = await _post_login(
            client, EXISTING_USER_LOOKUP_VALUE, DEFAULT_AUTHENTICATION_KEY
        )
        assert login.status_code == HTTPStatus.OK

    @pytest.mark.parametrize(
        "invalid_request_data",
        [
            pytest.param({}, id="empty-body"),
            pytest.param(
                _valid_rotate_payload(current_authentication_key=""),
                id="current-key-empty",
            ),
            pytest.param(
                _valid_rotate_payload(new_authentication_key=""), id="new-key-empty"
            ),
            pytest.param(
                _valid_rotate_payload(
                    new_authentication_key=NON_CANONICAL_AUTHENTICATION_KEY
                ),
                id="new-key-non-canonical",
            ),
            pytest.param(_valid_rotate_payload(new_salt=""), id="salt-empty"),
            pytest.param(
                _valid_rotate_payload(new_salt=OVERSIZED_SALT), id="salt-oversized"
            ),
            pytest.param(
                _valid_rotate_payload(new_salt=NEW_SALT[:-1]), id="salt-missing-padding"
            ),
            pytest.param(
                _valid_rotate_payload(new_salt=NEW_SALT + "A"),
                id="salt-extra-character",
            ),
            pytest.param(
                _valid_rotate_payload(new_salt=base64.b64encode(b"b" * 31).decode()),
                id="salt-31-bytes",
            ),
            pytest.param(
                _valid_rotate_payload(new_salt=base64.b64encode(b"b" * 33).decode()),
                id="salt-33-bytes",
            ),
            pytest.param(
                _valid_rotate_payload(new_salt=NEW_SALT[:-2] + "9="),
                id="salt-non-canonical",
            ),
            pytest.param(
                _valid_rotate_payload(
                    current_authentication_key=OVERSIZED_AUTHENTICATION_KEY
                ),
                id="current-key-oversized",
            ),
            pytest.param(
                _valid_rotate_payload(
                    new_authentication_key=OVERSIZED_AUTHENTICATION_KEY
                ),
                id="new-key-oversized",
            ),
            pytest.param(
                _valid_rotate_payload(new_kdf_memory_kb=-1), id="memory-negative"
            ),
            pytest.param(_valid_rotate_payload(new_kdf_memory_kb=0), id="memory-zero"),
            pytest.param(
                _valid_rotate_payload(new_kdf_memory_kb=65_535),
                id="memory-below-minimum",
            ),
            pytest.param(
                _valid_rotate_payload(new_kdf_memory_kb=1_048_577),
                id="memory-above-maximum",
            ),
            pytest.param(
                _valid_rotate_payload(new_kdf_iterations=-1), id="iterations-negative"
            ),
            pytest.param(
                _valid_rotate_payload(new_kdf_iterations=0), id="iterations-zero"
            ),
            pytest.param(
                _valid_rotate_payload(new_kdf_iterations=2),
                id="iterations-below-minimum",
            ),
            pytest.param(
                _valid_rotate_payload(new_kdf_iterations=11),
                id="iterations-above-maximum",
            ),
            pytest.param(
                _valid_rotate_payload(new_kdf_parallelism=-1), id="parallelism-negative"
            ),
            pytest.param(
                _valid_rotate_payload(new_kdf_parallelism=0), id="parallelism-zero"
            ),
        ],
    )
    async def test_rotate_credentials_with_invalid_request(
        self,
        client: AsyncClient,
        authenticated_user: AuthenticatedUser,
        invalid_request_data: dict[str, Any],
    ) -> None:
        response = await client.put(
            "/users/me/credentials",
            json=invalid_request_data,
            headers=authenticated_user.headers,
        )

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert response.json()["code"] == "VALIDATION_ERROR"


class TestLogout:
    """Integration tests for the DELETE /auth/session endpoint."""

    async def test_logout_returns_no_content_and_deletes_the_session(
        self,
        client: AsyncClient,
        db_session: AsyncSession,
        authenticated_user: AuthenticatedUser,
    ) -> None:
        response = await _delete_session(client, authenticated_user.headers)

        assert response.status_code == HTTPStatus.NO_CONTENT
        assert response.content == b""
        assert await _stored_token_hashes(db_session) == set()

    async def test_logout_keeps_the_other_sessions_of_the_user(
        self,
        client: AsyncClient,
        db_session: AsyncSession,
        authenticated_user: AuthenticatedUser,
    ) -> None:
        second_login = await _post_login(
            client, EXISTING_USER_LOOKUP_VALUE, DEFAULT_AUTHENTICATION_KEY
        )
        second_token = second_login.json()["session_token"]

        await _delete_session(client, authenticated_user.headers)

        assert await _stored_token_hashes(db_session) == {_hash_of(second_token)}
        still_valid = await _put_rotation(client, _bearer(second_token))
        assert still_valid.status_code == HTTPStatus.NO_CONTENT

    async def test_a_logout_that_also_records_a_use_deletes_the_session(
        self,
        client: AsyncClient,
        db_session: AsyncSession,
        clock: FakeClock,
        authenticated_user: AuthenticatedUser,
    ) -> None:
        # Past the recording interval, so the request records a use before it
        # logs out, in the same unit of work.
        clock.advance(timedelta(minutes=2))

        response = await _delete_session(client, authenticated_user.headers)

        assert response.status_code == HTTPStatus.NO_CONTENT
        assert await _stored_token_hashes(db_session) == set()

    async def test_a_rejected_logout_deletes_no_session(
        self,
        client: AsyncClient,
        db_session: AsyncSession,
        authenticated_user: AuthenticatedUser,
    ) -> None:
        response = await _delete_session(client, _bearer(UNSTORED_SESSION_TOKEN))

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert await _stored_token_hashes(db_session) == {
            _hash_of(authenticated_user.token)
        }


async def _probe_session(client: AsyncClient, token: str) -> Response:
    """Use a session without changing anything but its last use.

    The request is refused for its wrong current key, but only after the session
    authenticated: INVALID_CREDENTIALS means the session was accepted, and
    INVALID_SESSION that it was not.
    """
    return await _put_rotation(
        client, _bearer(token), current_authentication_key=OTHER_AUTHENTICATION_KEY
    )


class TestSessionUseRecording:
    """Accepted requests keep a session alive past the idle timeout."""

    async def test_a_recorded_use_keeps_an_idle_session_alive(
        self,
        client: AsyncClient,
        uow: SqlAlchemyUnitOfWork,
        clock: FakeClock,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        user = await create_registered_user()
        token, _ = await store_session_with_token(uow, user, issued_at=clock.now())

        # Every gap is under the idle timeout, but the total is well over it.
        for _ in range(3):
            clock.advance(timedelta(minutes=10))
            response = await _probe_session(client, token.value)
            assert response.json()["code"] == "INVALID_CREDENTIALS"


class TestSessionTokenConfidentiality:
    """The session token never reaches logs or error responses."""

    @pytest.mark.parametrize("send_request", _SESSION_ENDPOINTS)
    async def test_the_token_is_neither_logged_nor_echoed(
        self,
        client: AsyncClient,
        create_registered_user: Callable[..., Awaitable[User]],
        caplog: pytest.LogCaptureFixture,
        send_request: _SessionEndpoint,
    ) -> None:
        await create_registered_user()
        with caplog.at_level(logging.DEBUG):
            login = await _post_login(
                client, EXISTING_USER_LOOKUP_VALUE, DEFAULT_AUTHENTICATION_KEY
            )
            token = login.json()["session_token"]
            responses = [
                await send_request(client, _bearer(token)),
                await send_request(client, _bearer(token)),
                await send_request(client, _bearer(NON_CANONICAL_SESSION_TOKEN)),
            ]

        assert [response.status_code for response in responses] == [
            HTTPStatus.NO_CONTENT,
            HTTPStatus.UNAUTHORIZED,
            HTTPStatus.UNAUTHORIZED,
        ]
        for secret in (token, NON_CANONICAL_SESSION_TOKEN):
            assert secret not in caplog.text
            assert all(secret not in response.text for response in responses)


class TestUsernameBlindIndex:
    """The server stores and queries only the keyed index of the lookup value."""

    async def test_registration_stores_the_keyed_index_not_the_lookup_value(
        self, client: AsyncClient, db_session: AsyncSession
    ) -> None:
        payload = _valid_register_payload(username_hash=EXISTING_USER_LOOKUP_VALUE)

        response = await client.post("/users", json=payload)

        assert response.status_code == HTTPStatus.CREATED
        stored_indexes = (
            await db_session.scalars(select(UserModel.username_index))
        ).all()
        assert stored_indexes == [
            compute_test_username_index(EXISTING_USER_LOOKUP_VALUE).value
        ]
        assert EXISTING_USER_LOOKUP_VALUE not in stored_indexes

    async def test_user_stored_under_the_raw_lookup_value_is_not_found(
        self,
        client: AsyncClient,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        """A row keyed by the client value, as before ADR-009, must not match."""
        await create_registered_user(username_index=EXISTING_USER_LOOKUP_VALUE)

        response = await _post_login(
            client, EXISTING_USER_LOOKUP_VALUE, DEFAULT_AUTHENTICATION_KEY
        )

        assert response.status_code == HTTPStatus.UNAUTHORIZED

    async def test_lookup_value_and_index_never_reach_logs_or_responses(
        self, client: AsyncClient, caplog: pytest.LogCaptureFixture
    ) -> None:
        payload = _valid_register_payload(username_hash=EXISTING_USER_LOOKUP_VALUE)
        username_index = compute_test_username_index(EXISTING_USER_LOOKUP_VALUE).value

        with caplog.at_level(logging.DEBUG):
            responses = [
                await client.post("/users", json=payload),
                await client.post("/users", json=payload),
                await _post_login_options(client, EXISTING_USER_LOOKUP_VALUE),
                await _post_login(
                    client, EXISTING_USER_LOOKUP_VALUE, payload["authentication_key"]
                ),
                await _post_login(
                    client, EXISTING_USER_LOOKUP_VALUE, OTHER_AUTHENTICATION_KEY
                ),
            ]

        for username_value in (EXISTING_USER_LOOKUP_VALUE, username_index):
            assert username_value not in caplog.text
            for response in responses:
                assert username_value not in response.text


class TestAuthenticationKeyConfidentiality:
    """The Authentication Key is a live credential: no response or log carries it."""

    @pytest.mark.parametrize(
        ("method", "path", "payload"),
        [
            pytest.param(
                "POST",
                "/auth/login",
                {
                    "username_hash": UNKNOWN_USERNAME_HASH,
                    "authentication_key": NON_CANONICAL_AUTHENTICATION_KEY,
                },
                id="login",
            ),
            pytest.param(
                "POST",
                "/users",
                _valid_register_payload(
                    authentication_key=NON_CANONICAL_AUTHENTICATION_KEY
                ),
                id="registration",
            ),
            pytest.param(
                "PUT",
                "/users/me/credentials",
                _valid_rotate_payload(
                    current_authentication_key=NON_CANONICAL_AUTHENTICATION_KEY
                ),
                id="rotation-current-key",
            ),
            pytest.param(
                "PUT",
                "/users/me/credentials",
                _valid_rotate_payload(
                    new_authentication_key=NON_CANONICAL_AUTHENTICATION_KEY
                ),
                id="rotation-new-key",
            ),
        ],
    )
    async def test_a_malformed_key_is_neither_logged_nor_echoed(
        self,
        client: AsyncClient,
        authenticated_user: AuthenticatedUser,
        caplog: pytest.LogCaptureFixture,
        method: str,
        path: str,
        payload: dict[str, Any],
    ) -> None:
        with caplog.at_level(logging.DEBUG):
            response = await client.request(
                method, path, json=payload, headers=authenticated_user.headers
            )

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert NON_CANONICAL_AUTHENTICATION_KEY not in response.text
        assert NON_CANONICAL_AUTHENTICATION_KEY not in caplog.text

    async def test_a_well_formed_key_is_neither_logged_nor_echoed(
        self, client: AsyncClient, caplog: pytest.LogCaptureFixture
    ) -> None:
        with caplog.at_level(logging.DEBUG):
            registration = await client.post("/users", json=_valid_register_payload())
            rejected_login = await _post_login(
                client, NEW_USERNAME_HASH, OTHER_AUTHENTICATION_KEY
            )
            login = await _post_login(
                client, NEW_USERNAME_HASH, DEFAULT_AUTHENTICATION_KEY
            )
            headers = _bearer(login.json()["session_token"])
            rejected_rotation = await _put_rotation(
                client, headers, current_authentication_key=OTHER_AUTHENTICATION_KEY
            )
            rotation = await _put_rotation(client, headers)

        responses = [registration, rejected_login, login, rejected_rotation, rotation]
        assert [response.status_code for response in responses] == [
            HTTPStatus.CREATED,
            HTTPStatus.UNAUTHORIZED,
            HTTPStatus.OK,
            HTTPStatus.UNAUTHORIZED,
            HTTPStatus.NO_CONTENT,
        ]
        for key in (
            DEFAULT_AUTHENTICATION_KEY,
            OTHER_AUTHENTICATION_KEY,
            NEW_AUTHENTICATION_KEY,
        ):
            assert key not in caplog.text
            assert all(key not in response.text for response in responses)


class TestConcurrentModification:
    """Optimistic-locking conflicts surfaced through the HTTP API."""

    async def test_rotate_credentials_returns_409_when_user_changed_concurrently(
        self,
        client: AsyncClient,
        session_factory: async_sessionmaker[AsyncSession],
        authenticated_user: AuthenticatedUser,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Map a version conflict to a 409.

        Both writers of a user reserve it before changing it, so two of them cannot
        race this way; the test covers the defensive mapping, for any future writer
        that does not reserve. A competing write is injected between the use case's
        read and its update, which needs the use case to read through
        ``find_by_id_for_update`` and ``session_factory`` to share one connection
        (savepoint mode): the competing session sees the user created by the
        fixture, and its write is not blocked by a reservation held on that same
        connection.
        """
        existing_user = authenticated_user.user
        original_find_by_id = SqlAlchemyUserRepository.find_by_id_for_update

        async def find_then_lose_the_race(
            repository: SqlAlchemyUserRepository, user_id: UserId
        ) -> User | None:
            user = await original_find_by_id(repository, user_id)
            await _commit_competing_write(session_factory, user_id.value)
            return user

        monkeypatch.setattr(
            SqlAlchemyUserRepository, "find_by_id_for_update", find_then_lose_the_race
        )

        response = await _put_rotation(client, authenticated_user.headers)

        assert response.status_code == HTTPStatus.CONFLICT
        assert response.json()["code"] == "USER_CONCURRENT_MODIFICATION"
        assert str(existing_user.id.value) not in response.text


class TestCorruptedRecord:
    """A stored row that violates domain rules is a server fault, not a client one."""

    @pytest.mark.parametrize(
        ("method", "path", "payload"),
        [
            pytest.param(
                "POST",
                "/auth/login-options",
                {"username_hash": EXISTING_USER_LOOKUP_VALUE},
                id="login-options",
            ),
            pytest.param(
                "POST",
                "/auth/login",
                {
                    "username_hash": EXISTING_USER_LOOKUP_VALUE,
                    "authentication_key": DEFAULT_AUTHENTICATION_KEY,
                },
                id="login",
            ),
            pytest.param(
                "PUT", "/users/me/credentials", _valid_rotate_payload(), id="rotation"
            ),
        ],
    )
    async def test_a_corrupted_user_is_a_server_error_that_leaks_nothing(
        self,
        non_raising_client: AsyncClient,
        uow: SqlAlchemyUnitOfWork,
        create_registered_user: Callable[..., Awaitable[User]],
        corrupt_user_record: Callable[[UserId], Awaitable[None]],
        caplog: pytest.LogCaptureFixture,
        method: str,
        path: str,
        payload: dict[str, Any],
    ) -> None:
        existing_user = await create_registered_user()
        token, _ = await store_session_with_token(
            uow, existing_user, issued_at=datetime.now(UTC)
        )
        await corrupt_user_record(existing_user.id)

        with caplog.at_level(logging.DEBUG):
            response = await non_raising_client.request(
                method, path, json=payload, headers=_bearer(token.value)
            )

        assert response.status_code == HTTPStatus.INTERNAL_SERVER_ERROR
        assert response.json()["code"] == "INTERNAL_SERVER_ERROR"
        assert "KdfConfiguration" not in response.text
        error_records = [r for r in caplog.records if r.levelno == logging.ERROR]
        assert len(error_records) == 1
        # The log carries the full traceback, including the chained cause.
        assert "CorruptedRecordError" in caplog.text
        for secret in (
            *sensitive_values(existing_user),
            EXISTING_USER_LOOKUP_VALUE,
            DEFAULT_AUTHENTICATION_KEY,
            NEW_AUTHENTICATION_KEY,
            token.value,
        ):
            assert secret not in caplog.text
            assert secret not in response.text

    @pytest.mark.parametrize("send_request", _SESSION_ENDPOINTS)
    async def test_a_corrupted_session_is_a_server_error_and_not_a_rejection(
        self,
        non_raising_client: AsyncClient,
        uow: SqlAlchemyUnitOfWork,
        create_registered_user: Callable[..., Awaitable[User]],
        corrupt_stored_sessions: Callable[[], Awaitable[None]],
        caplog: pytest.LogCaptureFixture,
        send_request: _SessionEndpoint,
    ) -> None:
        """A 401 would pass the corruption off as a session that ended."""
        existing_user = await create_registered_user()
        token, _ = await store_session_with_token(
            uow, existing_user, issued_at=datetime.now(UTC)
        )
        await corrupt_stored_sessions()

        with caplog.at_level(logging.DEBUG):
            response = await send_request(non_raising_client, _bearer(token.value))

        assert response.status_code == HTTPStatus.INTERNAL_SERVER_ERROR
        assert response.json()["code"] == "INTERNAL_SERVER_ERROR"
        assert "CorruptedRecordError" in caplog.text
        assert token.value not in caplog.text
        assert token.value not in response.text


class TestUnparsableBody:
    """One parser and one handler serve every endpoint, so one endpoint is enough."""

    async def test_a_body_that_is_not_json_is_a_validation_error(
        self, client: AsyncClient
    ) -> None:
        response = await client.post(
            "/auth/login",
            content="{bad-json",
            headers={"Content-Type": "application/json"},
        )

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert response.json()["code"] == "VALIDATION_ERROR"


class TestDatabaseUnavailable:
    """Every endpoint reports a lost database as 503, not as a generic 500."""

    @pytest.mark.parametrize(
        ("method", "path", "payload"),
        [
            pytest.param(
                "POST",
                "/auth/login-options",
                {"username_hash": UNKNOWN_USERNAME_HASH},
                id="login-options",
            ),
            pytest.param(
                "POST",
                "/auth/login",
                {
                    "username_hash": UNKNOWN_USERNAME_HASH,
                    "authentication_key": DEFAULT_AUTHENTICATION_KEY,
                },
                id="login",
            ),
            pytest.param(
                "POST", "/users", _valid_register_payload(), id="registration"
            ),
            pytest.param(
                "PUT", "/users/me/credentials", _valid_rotate_payload(), id="rotation"
            ),
            pytest.param("DELETE", "/auth/session", None, id="logout"),
        ],
    )
    async def test_endpoint_returns_503_when_database_is_unreachable(
        self,
        unreachable_database_client: AsyncClient,
        method: str,
        path: str,
        payload: dict[str, Any] | None,
    ) -> None:
        # Well-formed, so that the session lookup is reached and fails there.
        headers = _bearer(Sha256SessionTokenService().generate_token().value)

        response = await unreachable_database_client.request(
            method, path, json=payload, headers=headers
        )

        assert response.status_code == HTTPStatus.SERVICE_UNAVAILABLE
        assert response.json()["code"] == "DATABASE_UNAVAILABLE"
        assert _DRIVER_MESSAGE not in response.text

    @pytest.mark.parametrize(
        ("make_unreachable", "driver_message"),
        [
            pytest.param(_on_a_closed_port, "Connect call failed", id="closed-port"),
            pytest.param(
                _with_a_wrong_password,
                "password authentication failed",
                id="wrong-password",
            ),
        ],
    )
    async def test_a_real_connection_failure_is_reported_as_503(
        self,
        test_database_url: str,
        caplog: pytest.LogCaptureFixture,
        make_unreachable: Callable[[URL], URL],
        driver_message: str,
    ) -> None:
        engine = create_async_engine(make_unreachable(make_url(test_database_url)))

        try:
            async with _api_client(async_sessionmaker(bind=engine)) as client:
                response = await _post_login_options(client, UNKNOWN_USERNAME_HASH)
        finally:
            await engine.dispose()

        assert response.status_code == HTTPStatus.SERVICE_UNAVAILABLE
        assert response.json()["code"] == "DATABASE_UNAVAILABLE"
        assert driver_message not in response.text
        assert "Database unavailable: POST /auth/login-options" in caplog.text
        assert driver_message not in caplog.text
