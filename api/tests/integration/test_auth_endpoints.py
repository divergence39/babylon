import base64
import logging
from collections.abc import AsyncGenerator, Awaitable, Callable
from datetime import UTC, datetime, timedelta
from http import HTTPStatus
from typing import Any, NamedTuple, cast
from uuid import UUID

import pytest
from httpx import ASGITransport, AsyncClient, Response
from sqlalchemy import delete, select, update
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from babylon.auth.application.ports import IClock
from babylon.auth.domain.entities import (
    SESSION_ABSOLUTE_LIFETIME,
    SESSION_IDLE_TIMEOUT,
    User,
)
from babylon.auth.domain.value_objects import (
    AuthenticationKey,
    SessionToken,
    SessionTokenHash,
    UserId,
    UsernameHash,
    UsernameIndex,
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
    get_delete_expired_sessions_use_case,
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

from .factories import (
    DEFAULT_AUTHENTICATION_KEY,
    TEST_AUTH_PEPPER,
    SessionFactory,
    UserFactory,
    sensitive_values,
)

# Lookup value the client sends for the user built by create_registered_user.
EXISTING_USER_LOOKUP_VALUE = "ziciPa56GT7tKXHt5xua255MCsQAAjsFQEQFfWcZyUU="
UNKNOWN_USERNAME_HASH = "a" * 42 + "A="
OTHER_UNKNOWN_USERNAME_HASH = "b" * 42 + "A="
TEST_FALLBACK_SALT_KEY = b"k" * 32
NEW_AUTHENTICATION_KEY = base64.b64encode(b"N" * 32).decode()
OTHER_AUTHENTICATION_KEY = base64.b64encode(b"O" * 32).decode()
# The same 32 bytes as DEFAULT_AUTHENTICATION_KEY, with the unused bits of the
# last Base64 character set: well-formed but not canonical.
NON_CANONICAL_AUTHENTICATION_KEY = DEFAULT_AUTHENTICATION_KEY[:-2] + "t="
TEST_USERNAME_PEPPER = b"u" * 32
# Well-formed apart from their size: only a length limit can reject them.
VALID_SALT = base64.b64encode(b"a" * 32).decode()
NEW_SALT = base64.b64encode(b"b" * 32).decode()
OVERSIZED_SALT = "a" * 10_000
OVERSIZED_AUTHENTICATION_KEY = "A" * 10_000
OTHER_USER_ID = "018e6c4e-5e13-7fa3-aecd-8c4cc87ed166"
# Well-formed Base64 of 32 bytes whose last character has the unused bits set.
NON_CANONICAL_SESSION_TOKEN = "A" * 42 + "B="
WRONG_SCHEME_HEADER = {"Authorization": "Basic dXNlcjpwYXNz"}
# Canonical, but no test ever stores a session under it.
UNSTORED_SESSION_TOKEN = base64.b64encode(b"u" * 32).decode()


def _override_dependencies(
    unit_of_work_factory: Callable[[], SqlAlchemyUnitOfWork],
) -> None:
    """Replace the dependencies that need the lifespan, which ASGITransport skips."""
    app.dependency_overrides[get_uow] = unit_of_work_factory
    app.dependency_overrides[get_fallback_salt_generator] = lambda: (
        HmacFallbackSaltGenerator(key=TEST_FALLBACK_SALT_KEY)
    )
    app.dependency_overrides[get_authentication_verifier_deriver] = lambda: (
        HmacAuthenticationVerifierDeriver(pepper=TEST_AUTH_PEPPER)
    )
    app.dependency_overrides[get_username_indexer] = lambda: HmacUsernameIndexer(
        pepper=TEST_USERNAME_PEPPER
    )


def _username_index_of(lookup_value: str) -> UsernameIndex:
    """Compute the index the API stores for a lookup value."""
    indexer = HmacUsernameIndexer(pepper=TEST_USERNAME_PEPPER)
    return indexer.compute_index(UsernameHash(lookup_value))


@pytest.fixture
async def client(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncGenerator[AsyncClient]:
    """Provide a function-scoped FastAPI TestClient for the test application."""

    def override_get_uow() -> SqlAlchemyUnitOfWork:
        """Dependency injection for the SqlAlchemyUnitOfWork."""
        return SqlAlchemyUnitOfWork(session_factory=session_factory)

    _override_dependencies(override_get_uow)

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as test_client:
        yield test_client

    app.dependency_overrides.clear()


@pytest.fixture
async def non_raising_client(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncGenerator[AsyncClient]:
    """Provide a client that returns the 500 response instead of re-raising.

    Starlette re-raises unhandled exceptions after sending the 500 response, which
    the default ASGITransport would propagate into the test.
    """

    def override_get_uow() -> SqlAlchemyUnitOfWork:
        return SqlAlchemyUnitOfWork(session_factory=session_factory)

    _override_dependencies(override_get_uow)

    async with AsyncClient(
        transport=ASGITransport(app=app, raise_app_exceptions=False),
        base_url="http://testserver",
    ) as test_client:
        yield test_client

    app.dependency_overrides.clear()


class _UnreachableDatabaseSession:
    """Session stand-in whose every database round-trip fails like a lost link."""

    def add(self, _instance: object) -> None:
        """Accept the instance: adding to a session never touches the network."""

    async def get(self, *_args: Any, **_kwargs: Any) -> None:
        raise _connection_lost()

    async def execute(self, *_args: Any, **_kwargs: Any) -> None:
        raise _connection_lost()

    async def flush(self) -> None:
        raise _connection_lost()

    async def commit(self) -> None:
        raise _connection_lost()

    async def rollback(self) -> None:
        raise _connection_lost()

    async def close(self) -> None:
        """Closing a session that never connected is a no-op."""

    def __getattr__(self, name: str) -> Any:
        # Fail loudly if the repository starts using a session method this
        # stand-in does not simulate, instead of surfacing a misleading 500.
        message = f"_UnreachableDatabaseSession does not simulate session.{name}"
        raise AssertionError(message)


def _connection_lost() -> OperationalError:
    return OperationalError("SELECT 1", {}, Exception("connection lost"))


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

    def override_get_uow() -> SqlAlchemyUnitOfWork:
        return SqlAlchemyUnitOfWork(
            session_factory=lambda: cast(AsyncSession, _UnreachableDatabaseSession())
        )

    _override_dependencies(override_get_uow)

    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as test_client:
        yield test_client

    app.dependency_overrides.clear()


class _SettableClock(IClock):
    """Clock whose time the test sets, to cross the session thresholds exactly."""

    def __init__(self, now: datetime) -> None:
        self._now = now

    def now(self) -> datetime:
        return self._now

    def set(self, now: datetime) -> None:
        self._now = now


@pytest.fixture
def clock() -> _SettableClock:
    """Provide the settable clock the API reads, starting at the current instant.

    Starting at the real time keeps tests that seed sessions relative to it valid;
    a test that needs another instant sets it explicitly.
    """
    settable_clock = _SettableClock(datetime.now(UTC))
    app.dependency_overrides[get_clock] = lambda: settable_clock
    return settable_clock


@pytest.fixture
def create_registered_user(
    uow: SqlAlchemyUnitOfWork,
    user_factory: type[UserFactory],
) -> Callable[..., Awaitable[User]]:
    """Provide an async factory to persist customized Users in the test DB.

    Unless overridden, the user is stored under the index of
    EXISTING_USER_LOOKUP_VALUE, as if it had registered through the API.
    """

    async def _create(**overrides: Any) -> User:
        overrides.setdefault(
            "username_index", _username_index_of(EXISTING_USER_LOOKUP_VALUE)
        )
        user = user_factory.build(**overrides)
        async with uow:
            await uow.users.add(user)
            await uow.commit()
        return user

    return _create


def _valid_register_payload(**overrides: Any) -> dict[str, Any]:
    """Provide a valid payload for registering a user."""
    return {
        "username_hash": "a" * 42 + "A=",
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
            UserModel.username_index == _username_index_of(lookup_value).value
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

        request_data = LoginOptionsRequest(username_hash=EXISTING_USER_LOOKUP_VALUE)

        response = await client.post(
            "/auth/login-options", json=request_data.model_dump(mode="json")
        )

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
            {},  # Missing required field 'username_hash'
            {"username_hash": ""},  # Empty string for 'username_hash'
            {"username_hash": 12345},  # Invalid type for 'username_hash'
        ],
    )
    async def test_get_login_options_with_invalid_request(
        self, client: AsyncClient, invalid_request_data: dict[str, Any]
    ) -> None:
        """Test the /auth/login-options endpoint with an invalid request."""

        response = await client.post("/auth/login-options", json=invalid_request_data)

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert response.json()["code"] == "VALIDATION_ERROR"

    async def test_get_login_options_with_broken_data(
        self, client: AsyncClient
    ) -> None:
        """Test the auth/login-options endpoint with broken data."""

        response = await client.post(
            "/auth/login-options",
            content="{bad-json",
            headers={"Content-Type": "application/json"},
        )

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

        request_data = LoginRequest(
            username_hash=EXISTING_USER_LOOKUP_VALUE,
            authentication_key=DEFAULT_AUTHENTICATION_KEY,
        )

        response = await client.post(
            "/auth/login", json=request_data.model_dump(mode="json")
        )

        assert response.status_code == HTTPStatus.OK
        assert response.json().keys() == {"session_token"}
        assert response.headers["Cache-Control"] == "no-store"
        token = response.json()["session_token"]
        token_bytes = base64.b64decode(token, validate=True)
        assert len(token_bytes) == 32
        assert base64.b64encode(token_bytes).decode() == token

    async def test_login_with_invalid_credentials(
        self,
        client: AsyncClient,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        """Test the /auth/login endpoint with invalid credentials."""

        await create_registered_user()

        request_data = LoginRequest(
            username_hash=EXISTING_USER_LOOKUP_VALUE,
            authentication_key=OTHER_AUTHENTICATION_KEY,
        )

        response = await client.post(
            "/auth/login", json=request_data.model_dump(mode="json")
        )

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert response.json()["code"] == "INVALID_CREDENTIALS"
        assert response.headers["WWW-Authenticate"] == "Bearer"

    async def test_login_with_nonexistent_user(
        self,
        client: AsyncClient,
    ) -> None:
        """Test the /auth/login endpoint with a non-existent user."""

        request_data = LoginRequest(
            username_hash="a" * 42 + "A=",
            authentication_key=DEFAULT_AUTHENTICATION_KEY,
        )

        response = await client.post(
            "/auth/login", json=request_data.model_dump(mode="json")
        )

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert response.json()["code"] == "INVALID_CREDENTIALS"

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

    async def test_login_rejection_of_a_malformed_key_does_not_reveal_user_existence(
        self,
        client: AsyncClient,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        """Rejected input must fail the same way for any username."""
        await create_registered_user()

        for_existing_user = await client.post(
            "/auth/login",
            json={
                "username_hash": EXISTING_USER_LOOKUP_VALUE,
                "authentication_key": NON_CANONICAL_AUTHENTICATION_KEY,
            },
        )
        for_unknown_user = await client.post(
            "/auth/login",
            json={
                "username_hash": UNKNOWN_USERNAME_HASH,
                "authentication_key": NON_CANONICAL_AUTHENTICATION_KEY,
            },
        )

        assert for_existing_user.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert for_existing_user.status_code == for_unknown_user.status_code
        assert for_existing_user.json() == for_unknown_user.json()

    @pytest.mark.parametrize(
        "invalid_request_data",
        [
            {},
            {
                "username_hash": "",
                "authentication_key": DEFAULT_AUTHENTICATION_KEY,
            },
            {"username_hash": "a" * 42 + "A=", "authentication_key": ""},
            {
                "username_hash": "a" * 42 + "A=",
                "authentication_key": OVERSIZED_AUTHENTICATION_KEY,
            },
            {
                "username_hash": "a" * 42 + "A=",
                "authentication_key": NON_CANONICAL_AUTHENTICATION_KEY,
            },
        ],
    )
    async def test_login_with_invalid_request(
        self, client: AsyncClient, invalid_request_data: dict[str, Any]
    ) -> None:

        response = await client.post("/auth/login", json=invalid_request_data)

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert response.json()["code"] == "VALIDATION_ERROR"

    async def test_login_with_broken_request(self, client: AsyncClient) -> None:
        """Test the /auth/login endpoint with broken request data."""

        response = await client.post(
            "/auth/login",
            content="{bad-json",
            headers={"Content-Type": "application/json"},
        )

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert response.json()["code"] == "VALIDATION_ERROR"


class _FailingCleanup:
    """Cleanup stand-in whose database is lost, as the real use case would report."""

    async def __call__(self) -> None:
        raise DatabaseUnavailableError() from _connection_lost()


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
        expected_hash = Sha256SessionTokenService().hash_token(SessionToken(token))
        assert stored.token_hash == expected_hash.value
        row_values = (stored.token_hash, str(stored.user_id), str(stored.issued_at))
        assert all(token not in value for value in row_values)

    async def test_the_session_is_stamped_with_the_time_of_the_login(
        self,
        client: AsyncClient,
        db_session: AsyncSession,
        clock: _SettableClock,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        await create_registered_user()

        await _post_login(
            client, EXISTING_USER_LOOKUP_VALUE, DEFAULT_AUTHENTICATION_KEY
        )

        (stored,) = await _stored_sessions(db_session)
        assert stored.issued_at == clock.now()
        assert stored.last_used_at == clock.now()

    async def test_every_login_opens_a_distinct_session(
        self,
        client: AsyncClient,
        db_session: AsyncSession,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        await create_registered_user()

        first = await _post_login(
            client, EXISTING_USER_LOOKUP_VALUE, DEFAULT_AUTHENTICATION_KEY
        )
        second = await _post_login(
            client, EXISTING_USER_LOOKUP_VALUE, DEFAULT_AUTHENTICATION_KEY
        )

        assert first.json()["session_token"] != second.json()["session_token"]
        assert len(await _stored_sessions(db_session)) == 2

    @pytest.mark.parametrize(
        ("lookup_value", "authentication_key"),
        [
            (EXISTING_USER_LOOKUP_VALUE, OTHER_AUTHENTICATION_KEY),
            (UNKNOWN_USERNAME_HASH, DEFAULT_AUTHENTICATION_KEY),
        ],
        ids=["wrong-key", "unknown-user"],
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


class TestLoginCleansExpiredSessions:
    """A login deletes the sessions that expired, whoever they belong to."""

    async def test_expired_sessions_of_any_user_are_deleted_and_valid_ones_kept(
        self,
        client: AsyncClient,
        uow: SqlAlchemyUnitOfWork,
        db_session: AsyncSession,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        existing_user = await create_registered_user()
        other_user = await create_registered_user(
            user_id=OTHER_USER_ID,
            username_index="T09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT08=",
        )
        now = datetime.now(UTC)
        long_ago = now - timedelta(days=1)
        expired = [
            SessionFactory.build(user_id=existing_user.id, issued_at=long_ago),
            SessionFactory.build(user_id=other_user.id, issued_at=long_ago),
        ]
        valid = SessionFactory.build(
            user_id=other_user.id, issued_at=now - timedelta(minutes=1)
        )
        async with uow:
            for session in (*expired, valid):
                await uow.sessions.add(session)
            await uow.commit()

        response = await _post_login(
            client, EXISTING_USER_LOOKUP_VALUE, DEFAULT_AUTHENTICATION_KEY
        )

        assert response.status_code == HTTPStatus.OK
        stored_hashes = {row.token_hash for row in await _stored_sessions(db_session)}
        assert valid.token_hash.value in stored_hashes
        assert all(session.token_hash.value not in stored_hashes for session in expired)
        # The valid session and the one the login just opened.
        assert len(stored_hashes) == 2

    async def test_authentication_and_cleanup_share_one_unit_of_work(
        self,
        client: AsyncClient,
        session_factory: async_sessionmaker[AsyncSession],
        uow: SqlAlchemyUnitOfWork,
        db_session: AsyncSession,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        # FastAPI caches the unit of work per request, so the second use case
        # reuses the instance of the first: this pins that it still works.
        existing_user = await create_registered_user()
        expired = SessionFactory.build(
            user_id=existing_user.id, issued_at=datetime.now(UTC) - timedelta(days=1)
        )
        async with uow:
            await uow.sessions.add(expired)
            await uow.commit()
        created: list[SqlAlchemyUnitOfWork] = []

        def counting_get_uow() -> SqlAlchemyUnitOfWork:
            created.append(SqlAlchemyUnitOfWork(session_factory=session_factory))
            return created[-1]

        app.dependency_overrides[get_uow] = counting_get_uow

        response = await _post_login(
            client, EXISTING_USER_LOOKUP_VALUE, DEFAULT_AUTHENTICATION_KEY
        )

        assert response.status_code == HTTPStatus.OK
        assert len(created) == 1
        stored_hashes = {row.token_hash for row in await _stored_sessions(db_session)}
        assert expired.token_hash.value not in stored_hashes
        assert len(stored_hashes) == 1

    async def test_a_cleanup_failure_does_not_fail_the_login(
        self,
        client: AsyncClient,
        db_session: AsyncSession,
        create_registered_user: Callable[..., Awaitable[User]],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        await create_registered_user()
        app.dependency_overrides[get_delete_expired_sessions_use_case] = lambda: (
            _FailingCleanup()
        )

        with caplog.at_level(logging.DEBUG):
            response = await _post_login(
                client, EXISTING_USER_LOOKUP_VALUE, DEFAULT_AUTHENTICATION_KEY
            )

        assert response.status_code == HTTPStatus.OK
        token = response.json()["session_token"]
        (stored,) = await _stored_sessions(db_session)
        assert stored.token_hash == (
            Sha256SessionTokenService().hash_token(SessionToken(token)).value
        )
        warnings = [
            record
            for record in caplog.records
            if record.levelno == logging.WARNING
            and record.name == "babylon.auth.presentation.router"
        ]
        assert len(warnings) == 1
        assert "OperationalError" in warnings[0].getMessage()
        assert token not in caplog.text
        assert stored.token_hash not in caplog.text

    async def test_a_cleanup_bug_is_not_swallowed(
        self,
        non_raising_client: AsyncClient,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        class _BuggyCleanup:
            async def __call__(self) -> None:
                raise RuntimeError("bug")

        await create_registered_user()
        app.dependency_overrides[get_delete_expired_sessions_use_case] = lambda: (
            _BuggyCleanup()
        )

        response = await _post_login(
            non_raising_client, EXISTING_USER_LOOKUP_VALUE, DEFAULT_AUTHENTICATION_KEY
        )

        assert response.status_code == HTTPStatus.INTERNAL_SERVER_ERROR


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
        body = response.json()
        assert "user_id" in body
        assert isinstance(body["user_id"], str)
        assert len(body["user_id"]) > 0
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

    async def test_register_user_accepts_the_maximum_kdf_parameters(
        self, client: AsyncClient
    ) -> None:
        payload = _valid_register_payload(
            kdf_memory_kb=1_048_576, kdf_iterations=10, kdf_parallelism=16
        )

        response = await client.post("/users", json=payload)

        assert response.status_code == HTTPStatus.CREATED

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
        expected = HmacAuthenticationVerifierDeriver(
            pepper=TEST_AUTH_PEPPER
        ).derive_verifier(AuthenticationKey(payload["authentication_key"]))
        assert stored_verifier == expected.value

    async def test_register_user_with_existing_username(
        self,
        client: AsyncClient,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        """Test the /users endpoint with an existing username."""

        await create_registered_user()

        request_data = RegisterUserRequest(
            **_valid_register_payload(username_hash=EXISTING_USER_LOOKUP_VALUE)
        )

        response = await client.post(
            "/users", json=request_data.model_dump(mode="json")
        )

        assert response.status_code == HTTPStatus.CONFLICT
        assert response.json()["code"] == "USER_ALREADY_EXISTS"

    @pytest.mark.parametrize(
        "invalid_request_data",
        [
            {},  # Missing all required fields
            _valid_register_payload(username_hash=""),
            _valid_register_payload(authentication_key=""),
            _valid_register_payload(
                authentication_key=NON_CANONICAL_AUTHENTICATION_KEY
            ),
            _valid_register_payload(salt=""),
            _valid_register_payload(salt=OVERSIZED_SALT),
            _valid_register_payload(salt=VALID_SALT[:-1]),  # 43 characters
            _valid_register_payload(salt=VALID_SALT + "A"),  # 45 characters
            _valid_register_payload(salt=base64.b64encode(b"a" * 31).decode()),
            _valid_register_payload(salt=base64.b64encode(b"a" * 33).decode()),
            _valid_register_payload(salt=VALID_SALT[:-2] + "9="),  # non-canonical
            _valid_register_payload(authentication_key=OVERSIZED_AUTHENTICATION_KEY),
            _valid_register_payload(kdf_memory_kb=-1),
            _valid_register_payload(kdf_memory_kb=0),
            _valid_register_payload(kdf_memory_kb=65_535),
            _valid_register_payload(kdf_memory_kb=1_048_577),
            _valid_register_payload(kdf_iterations=-1),
            _valid_register_payload(kdf_iterations=0),
            _valid_register_payload(kdf_iterations=2),
            _valid_register_payload(kdf_iterations=11),
            _valid_register_payload(kdf_parallelism=-1),
            _valid_register_payload(kdf_parallelism=0),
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

    async def test_register_user_with_broken_request(self, client: AsyncClient) -> None:
        """Test the auth/register endpoint with a broken request."""

        response = await client.post(
            "/users",
            content="{bad-json",
            headers={"Content-Type": "application/json"},
        )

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
    clock: _SettableClock,  # noqa: ARG001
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


async def _seed_session(
    uow: SqlAlchemyUnitOfWork,
    user: User,
    *,
    issued_at: datetime,
    last_used_at: datetime | None = None,
) -> str:
    """Store a session of the user and return the token that opens it."""
    service = Sha256SessionTokenService()
    token = service.generate_token()
    session = SessionFactory.build(
        user_id=user.id,
        token_hash=service.hash_token(token),
        issued_at=issued_at,
        last_used_at=last_used_at,
    )
    async with uow:
        await uow.sessions.add(session)
        await uow.commit()
    return token.value


async def _stored_token_hashes(db_session: AsyncSession) -> set[str]:
    result = await db_session.scalars(select(SessionModel.token_hash))
    return set(result)


async def _stored_last_use(db_session: AsyncSession, token: str) -> datetime:
    result = await db_session.execute(
        select(SessionModel.last_used_at).where(
            SessionModel.token_hash == _hash_of(token)
        )
    )
    return result.scalar_one()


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
        token = await _seed_session(
            uow,
            authenticated_user.user,
            issued_at=now - issued_ago,
            last_used_at=now - last_used_ago,
        )
        return _bearer(token)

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
        baseline = await send_request(client, {})

        response = await send_request(client, headers)

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert response.json() == {
            "code": "INVALID_SESSION",
            "detail": AUTH_ERROR_DETAILS["INVALID_SESSION"],
        }
        assert response.content == baseline.content
        assert response.headers["WWW-Authenticate"] == "Bearer"


class TestRotateCredentials:
    """Integration tests for the /users/me/credentials endpoint."""

    async def test_rotation_with_a_valid_session_stores_the_new_credentials(
        self, client: AsyncClient, authenticated_user: AuthenticatedUser
    ) -> None:
        payload = _valid_rotate_payload()

        response = await client.put(
            "/users/me/credentials", json=payload, headers=authenticated_user.headers
        )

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

    async def test_the_session_that_rotated_is_revoked(
        self, client: AsyncClient, authenticated_user: AuthenticatedUser
    ) -> None:
        await _put_rotation(client, authenticated_user.headers)

        response = await _put_rotation(
            client,
            authenticated_user.headers,
            current_authentication_key=NEW_AUTHENTICATION_KEY,
        )

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert response.json()["code"] == "INVALID_SESSION"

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
            username_index=_username_index_of(OTHER_UNKNOWN_USERNAME_HASH).value,
        )
        now = datetime.now(UTC)
        other_login = await _seed_session(uow, other_user, issued_at=now)
        for _ in range(2):
            await _seed_session(uow, authenticated_user.user, issued_at=now)

        response = await _put_rotation(client, authenticated_user.headers)

        assert response.status_code == HTTPStatus.NO_CONTENT
        assert await _stored_token_hashes(db_session) == {_hash_of(other_login)}

    async def test_the_new_credentials_open_a_new_working_session(
        self, client: AsyncClient, authenticated_user: AuthenticatedUser
    ) -> None:
        await _put_rotation(client, authenticated_user.headers)
        login = await _post_login(
            client, EXISTING_USER_LOOKUP_VALUE, NEW_AUTHENTICATION_KEY
        )

        response = await _put_rotation(
            client,
            _bearer(login.json()["session_token"]),
            current_authentication_key=NEW_AUTHENTICATION_KEY,
            new_authentication_key=OTHER_AUTHENTICATION_KEY,
        )

        assert response.status_code == HTTPStatus.NO_CONTENT

    async def test_the_bearer_scheme_is_case_insensitive(
        self, client: AsyncClient, authenticated_user: AuthenticatedUser
    ) -> None:
        # RFC 9110 section 11.1: authentication scheme names are case-insensitive.
        response = await _put_rotation(
            client, {"Authorization": f"bearer {authenticated_user.token}"}
        )

        assert response.status_code == HTTPStatus.NO_CONTENT

    async def test_a_user_id_in_the_body_is_ignored(
        self,
        client: AsyncClient,
        authenticated_user: AuthenticatedUser,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        other_user = await create_registered_user(
            user_id=OTHER_USER_ID,
            username_index=_username_index_of(OTHER_UNKNOWN_USERNAME_HASH).value,
        )

        response = await _put_rotation(
            client, authenticated_user.headers, user_id=str(other_user.id.value)
        )

        assert response.status_code == HTTPStatus.NO_CONTENT
        own_new_login = await _post_login(
            client, EXISTING_USER_LOOKUP_VALUE, NEW_AUTHENTICATION_KEY
        )
        other_login = await _post_login(
            client, OTHER_UNKNOWN_USERNAME_HASH, DEFAULT_AUTHENTICATION_KEY
        )
        other_new_login = await _post_login(
            client, OTHER_UNKNOWN_USERNAME_HASH, NEW_AUTHENTICATION_KEY
        )
        assert own_new_login.status_code == HTTPStatus.OK
        assert other_login.status_code == HTTPStatus.OK
        assert other_new_login.status_code == HTTPStatus.UNAUTHORIZED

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
        other_login = await _seed_session(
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
            _hash_of(other_login),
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
            raise DatabaseUnavailableError() from _connection_lost()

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
        clock: _SettableClock,
        authenticated_user: AuthenticatedUser,
    ) -> None:
        # Past the recording interval, so the request records a use before it
        # rotates, in the same unit of work.
        clock.set(clock.now() + timedelta(minutes=2))

        response = await _put_rotation(client, authenticated_user.headers)

        assert response.status_code == HTTPStatus.NO_CONTENT
        assert await _stored_token_hashes(db_session) == set()

    @pytest.mark.usefixtures("authenticated_user")
    @pytest.mark.parametrize(
        "headers", [{}, WRONG_SCHEME_HEADER], ids=["no-header", "basic-scheme"]
    )
    async def test_a_rejected_request_does_not_rotate_the_credentials(
        self, client: AsyncClient, headers: dict[str, str]
    ) -> None:
        await _put_rotation(client, headers)

        login = await _post_login(
            client, EXISTING_USER_LOOKUP_VALUE, DEFAULT_AUTHENTICATION_KEY
        )
        assert login.status_code == HTTPStatus.OK

    async def test_authentication_is_checked_before_the_body_is_validated(
        self, client: AsyncClient
    ) -> None:
        response = await client.put("/users/me/credentials", json={})

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert response.json()["code"] == "INVALID_SESSION"

    @pytest.mark.parametrize(
        "invalid_request_data",
        [
            {},  # Missing all required fields
            _valid_rotate_payload(current_authentication_key=""),
            _valid_rotate_payload(new_authentication_key=""),
            _valid_rotate_payload(
                new_authentication_key=NON_CANONICAL_AUTHENTICATION_KEY
            ),
            _valid_rotate_payload(new_salt=""),
            _valid_rotate_payload(new_salt=OVERSIZED_SALT),
            _valid_rotate_payload(new_salt=NEW_SALT[:-1]),  # 43 characters
            _valid_rotate_payload(new_salt=NEW_SALT + "A"),  # 45 characters
            _valid_rotate_payload(new_salt=base64.b64encode(b"b" * 31).decode()),
            _valid_rotate_payload(new_salt=base64.b64encode(b"b" * 33).decode()),
            _valid_rotate_payload(new_salt=NEW_SALT[:-2] + "9="),  # non-canonical
            _valid_rotate_payload(
                current_authentication_key=OVERSIZED_AUTHENTICATION_KEY
            ),
            _valid_rotate_payload(new_authentication_key=OVERSIZED_AUTHENTICATION_KEY),
            _valid_rotate_payload(new_kdf_memory_kb=-1),
            _valid_rotate_payload(new_kdf_memory_kb=0),
            _valid_rotate_payload(new_kdf_memory_kb=65_535),
            _valid_rotate_payload(new_kdf_memory_kb=1_048_577),
            _valid_rotate_payload(new_kdf_iterations=-1),
            _valid_rotate_payload(new_kdf_iterations=0),
            _valid_rotate_payload(new_kdf_iterations=2),
            _valid_rotate_payload(new_kdf_iterations=11),
            _valid_rotate_payload(new_kdf_parallelism=-1),
            _valid_rotate_payload(new_kdf_parallelism=0),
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

    async def test_rotate_credentials_with_broken_request(
        self, client: AsyncClient, authenticated_user: AuthenticatedUser
    ) -> None:
        response = await client.put(
            "/users/me/credentials",
            content="{bad-json",
            headers={
                "Content-Type": "application/json",
                **authenticated_user.headers,
            },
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

    async def test_the_token_of_a_closed_session_cannot_log_out_again(
        self, client: AsyncClient, authenticated_user: AuthenticatedUser
    ) -> None:
        await _delete_session(client, authenticated_user.headers)

        response = await _delete_session(client, authenticated_user.headers)

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert response.json()["code"] == "INVALID_SESSION"
        assert response.headers["WWW-Authenticate"] == "Bearer"

    async def test_the_token_of_a_closed_session_cannot_rotate_credentials(
        self, client: AsyncClient, authenticated_user: AuthenticatedUser
    ) -> None:
        await _delete_session(client, authenticated_user.headers)

        response = await _put_rotation(client, authenticated_user.headers)

        assert response.status_code == HTTPStatus.UNAUTHORIZED
        assert response.json()["code"] == "INVALID_SESSION"
        assert response.headers["WWW-Authenticate"] == "Bearer"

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

    async def test_logout_keeps_the_sessions_of_other_users(
        self,
        client: AsyncClient,
        uow: SqlAlchemyUnitOfWork,
        db_session: AsyncSession,
        authenticated_user: AuthenticatedUser,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        other_user = await create_registered_user(
            user_id=OTHER_USER_ID,
            username_index=_username_index_of(OTHER_UNKNOWN_USERNAME_HASH).value,
        )
        other_token = await _seed_session(uow, other_user, issued_at=datetime.now(UTC))

        await _delete_session(client, authenticated_user.headers)

        assert await _stored_token_hashes(db_session) == {_hash_of(other_token)}

    async def test_a_logout_that_also_records_a_use_deletes_the_session(
        self,
        client: AsyncClient,
        db_session: AsyncSession,
        clock: _SettableClock,
        authenticated_user: AuthenticatedUser,
    ) -> None:
        # Past the recording interval, so the request records a use before it
        # logs out, in the same unit of work.
        clock.set(clock.now() + timedelta(minutes=2))

        response = await _delete_session(client, authenticated_user.headers)

        assert response.status_code == HTTPStatus.NO_CONTENT
        assert await _stored_token_hashes(db_session) == set()

    async def test_a_rejected_logout_deletes_no_session(
        self,
        client: AsyncClient,
        db_session: AsyncSession,
        authenticated_user: AuthenticatedUser,
    ) -> None:
        await _delete_session(client, _bearer(UNSTORED_SESSION_TOKEN))

        assert await _stored_token_hashes(db_session) == {
            _hash_of(authenticated_user.token)
        }

    async def test_a_logout_that_loses_a_race_with_another_logout_succeeds(
        self,
        client: AsyncClient,
        session_factory: async_sessionmaker[AsyncSession],
        authenticated_user: AuthenticatedUser,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Delete the session from another transaction after it authenticated.

        Both requests then pass authentication; the loser deletes nothing and
        must not fail.
        """
        original_delete = SqlAlchemySessionRepository.delete

        async def delete_after_a_competing_delete(
            repository: SqlAlchemySessionRepository, token_hash: SessionTokenHash
        ) -> None:
            async with session_factory() as competing_session:
                await competing_session.execute(
                    delete(SessionModel).where(
                        SessionModel.token_hash == token_hash.value
                    )
                )
                await competing_session.commit()
            await original_delete(repository, token_hash)

        monkeypatch.setattr(
            SqlAlchemySessionRepository, "delete", delete_after_a_competing_delete
        )

        response = await _delete_session(client, authenticated_user.headers)

        assert response.status_code == HTTPStatus.NO_CONTENT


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
    """A request moves the last use forward at most once per minute."""

    async def test_a_request_within_the_minute_does_not_record_a_use(
        self,
        client: AsyncClient,
        uow: SqlAlchemyUnitOfWork,
        db_session: AsyncSession,
        clock: _SettableClock,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        user = await create_registered_user()
        issued_at = clock.now()
        token = await _seed_session(uow, user, issued_at=issued_at)
        clock.set(issued_at + timedelta(seconds=59))

        response = await _probe_session(client, token)

        assert response.json()["code"] == "INVALID_CREDENTIALS"
        assert await _stored_last_use(db_session, token) == issued_at

    async def test_a_request_after_a_minute_records_the_use(
        self,
        client: AsyncClient,
        uow: SqlAlchemyUnitOfWork,
        db_session: AsyncSession,
        clock: _SettableClock,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        user = await create_registered_user()
        issued_at = clock.now()
        token = await _seed_session(uow, user, issued_at=issued_at)
        clock.set(issued_at + timedelta(minutes=2))

        response = await _probe_session(client, token)

        # The use is committed even though the rotation itself is refused.
        assert response.json()["code"] == "INVALID_CREDENTIALS"
        assert await _stored_last_use(db_session, token) == clock.now()

    async def test_a_recorded_use_keeps_an_idle_session_alive(
        self,
        client: AsyncClient,
        uow: SqlAlchemyUnitOfWork,
        clock: _SettableClock,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        user = await create_registered_user()
        issued_at = clock.now()
        token = await _seed_session(uow, user, issued_at=issued_at)

        # Every gap is under the idle timeout, but the total is well over it.
        for minutes in (10, 20, 30):
            clock.set(issued_at + timedelta(minutes=minutes))
            response = await _probe_session(client, token)
            assert response.json()["code"] == "INVALID_CREDENTIALS"

    async def test_a_session_expires_fifteen_minutes_after_the_last_recorded_use(
        self,
        client: AsyncClient,
        uow: SqlAlchemyUnitOfWork,
        clock: _SettableClock,
        create_registered_user: Callable[..., Awaitable[User]],
    ) -> None:
        user = await create_registered_user()
        issued_at = clock.now()
        token = await _seed_session(uow, user, issued_at=issued_at)
        clock.set(issued_at + timedelta(minutes=10))
        recorded = await _probe_session(client, token)
        assert recorded.json()["code"] == "INVALID_CREDENTIALS"

        clock.set(issued_at + timedelta(minutes=10) + SESSION_IDLE_TIMEOUT)
        expired = await _probe_session(client, token)

        assert expired.status_code == HTTPStatus.UNAUTHORIZED
        assert expired.json()["code"] == "INVALID_SESSION"


class TestSessionAbsoluteLifetime:
    """A session ends four hours after its login, however busy it is."""

    async def test_a_session_in_constant_use_is_rejected_exactly_four_hours_after_login(
        self,
        client: AsyncClient,
        clock: _SettableClock,
        authenticated_user: AuthenticatedUser,
    ) -> None:
        issued_at = clock.now()
        # Used every ten minutes, so the idle timeout never triggers.
        for minutes in range(10, 4 * 60, 10):
            clock.set(issued_at + timedelta(minutes=minutes))
            response = await _probe_session(client, authenticated_user.token)
            assert response.json()["code"] == "INVALID_CREDENTIALS"
        clock.set(issued_at + SESSION_ABSOLUTE_LIFETIME - timedelta(seconds=1))
        last_accepted = await _probe_session(client, authenticated_user.token)
        clock.set(issued_at + SESSION_ABSOLUTE_LIFETIME)

        rejected = await _probe_session(client, authenticated_user.token)

        assert last_accepted.json()["code"] == "INVALID_CREDENTIALS"
        assert rejected.status_code == HTTPStatus.UNAUTHORIZED
        assert rejected.json()["code"] == "INVALID_SESSION"


class TestSessionTokenConfidentiality:
    """The session token and its hash never reach logs or error responses."""

    async def test_neither_the_token_nor_its_hash_is_logged_or_echoed(
        self,
        client: AsyncClient,
        create_registered_user: Callable[..., Awaitable[User]],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        await create_registered_user()
        with caplog.at_level(logging.DEBUG):
            login = await _post_login(
                client, EXISTING_USER_LOOKUP_VALUE, DEFAULT_AUTHENTICATION_KEY
            )
            token = login.json()["session_token"]
            responses = [
                await _put_rotation(client, _bearer(token)),
                await _put_rotation(client, _bearer(token)),
                await _put_rotation(client, _bearer(NON_CANONICAL_SESSION_TOKEN)),
            ]

        assert [response.status_code for response in responses] == [
            HTTPStatus.NO_CONTENT,
            HTTPStatus.UNAUTHORIZED,
            HTTPStatus.UNAUTHORIZED,
        ]
        for secret in (token, _hash_of(token), NON_CANONICAL_SESSION_TOKEN):
            assert secret not in caplog.text
            assert all(secret not in response.text for response in responses)

    async def test_logout_neither_logs_nor_echoes_the_token_or_its_hash(
        self,
        client: AsyncClient,
        create_registered_user: Callable[..., Awaitable[User]],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        await create_registered_user()
        with caplog.at_level(logging.DEBUG):
            login = await _post_login(
                client, EXISTING_USER_LOOKUP_VALUE, DEFAULT_AUTHENTICATION_KEY
            )
            token = login.json()["session_token"]
            responses = [
                await _delete_session(client, _bearer(token)),
                await _delete_session(client, _bearer(token)),
                await _delete_session(client, _bearer(NON_CANONICAL_SESSION_TOKEN)),
            ]

        assert [response.status_code for response in responses] == [
            HTTPStatus.NO_CONTENT,
            HTTPStatus.UNAUTHORIZED,
            HTTPStatus.UNAUTHORIZED,
        ]
        for secret in (token, _hash_of(token), NON_CANONICAL_SESSION_TOKEN):
            assert secret not in caplog.text
            assert all(secret not in response.text for response in responses)

    async def test_a_corrupted_session_does_not_leak_the_token_into_logs_or_responses(
        self,
        non_raising_client: AsyncClient,
        authenticated_user: AuthenticatedUser,
        corrupt_stored_sessions: Callable[[], Awaitable[None]],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        await corrupt_stored_sessions()
        token = authenticated_user.token

        with caplog.at_level(logging.ERROR):
            response = await _put_rotation(
                non_raising_client, authenticated_user.headers
            )

        assert response.status_code == HTTPStatus.INTERNAL_SERVER_ERROR
        # The log carries the full traceback, including the chained cause.
        assert caplog.text
        for secret in (token, _hash_of(token)):
            assert secret not in caplog.text
            assert secret not in response.text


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
        assert stored_indexes == [_username_index_of(EXISTING_USER_LOOKUP_VALUE).value]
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

    async def test_second_registration_with_the_same_lookup_value_conflicts(
        self, client: AsyncClient
    ) -> None:
        payload = _valid_register_payload(username_hash=EXISTING_USER_LOOKUP_VALUE)

        first = await client.post("/users", json=payload)
        second = await client.post("/users", json=payload)

        assert first.status_code == HTTPStatus.CREATED
        assert second.status_code == HTTPStatus.CONFLICT
        assert second.json()["code"] == "USER_ALREADY_EXISTS"

    async def test_lookup_value_and_index_never_reach_logs_or_responses(
        self, client: AsyncClient, caplog: pytest.LogCaptureFixture
    ) -> None:
        payload = _valid_register_payload(username_hash=EXISTING_USER_LOOKUP_VALUE)
        username_index = _username_index_of(EXISTING_USER_LOOKUP_VALUE).value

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


class TestSaltValidationErrors:
    """A malformed salt is rejected with 422 before any lookup."""

    async def test_register_user_rejects_a_malformed_salt_with_422(
        self, client: AsyncClient
    ) -> None:
        response = await client.post(
            "/users", json=_valid_register_payload(salt=VALID_SALT + "A")
        )

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert response.json()["code"] == "VALIDATION_ERROR"

    async def test_rotate_credentials_rejects_a_malformed_salt_with_422(
        self, client: AsyncClient, authenticated_user: AuthenticatedUser
    ) -> None:
        response = await _put_rotation(
            client, authenticated_user.headers, new_salt=NEW_SALT + "A"
        )

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert response.json()["code"] == "VALIDATION_ERROR"


class TestAuthenticationKeyConfidentiality:
    """The Authentication Key is a live credential: no response or log carries it."""

    @pytest.mark.parametrize(
        ("method", "path", "payload"),
        [
            (
                "POST",
                "/auth/login",
                {
                    "username_hash": UNKNOWN_USERNAME_HASH,
                    "authentication_key": NON_CANONICAL_AUTHENTICATION_KEY,
                },
            ),
            (
                "POST",
                "/users",
                _valid_register_payload(
                    authentication_key=NON_CANONICAL_AUTHENTICATION_KEY
                ),
            ),
            (
                "PUT",
                "/users/me/credentials",
                _valid_rotate_payload(
                    current_authentication_key=NON_CANONICAL_AUTHENTICATION_KEY
                ),
            ),
            (
                "PUT",
                "/users/me/credentials",
                _valid_rotate_payload(
                    new_authentication_key=NON_CANONICAL_AUTHENTICATION_KEY
                ),
            ),
        ],
        ids=["login", "register", "rotate", "rotate-new"],
    )
    async def test_a_rejected_key_is_not_echoed_in_the_response(
        self,
        client: AsyncClient,
        authenticated_user: AuthenticatedUser,
        method: str,
        path: str,
        payload: dict[str, Any],
    ) -> None:
        response = await client.request(
            method, path, json=payload, headers=authenticated_user.headers
        )

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert NON_CANONICAL_AUTHENTICATION_KEY not in response.text

    async def test_a_login_failing_on_a_corrupted_record_does_not_log_the_key(
        self,
        non_raising_client: AsyncClient,
        create_registered_user: Callable[..., Awaitable[User]],
        corrupt_user_record: Callable[[UserId], Awaitable[None]],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        existing_user = await create_registered_user()
        await corrupt_user_record(existing_user.id)

        with caplog.at_level(logging.ERROR):
            response = await _post_login(
                non_raising_client,
                EXISTING_USER_LOOKUP_VALUE,
                DEFAULT_AUTHENTICATION_KEY,
            )

        assert response.status_code == HTTPStatus.INTERNAL_SERVER_ERROR
        # The log carries the full traceback, including the chained cause.
        assert caplog.text
        for secret in (DEFAULT_AUTHENTICATION_KEY, *sensitive_values(existing_user)):
            assert secret not in caplog.text
            assert secret not in response.text


class TestConcurrentModification:
    """Optimistic-locking conflicts surfaced through the HTTP API."""

    async def test_rotate_credentials_returns_409_when_user_changed_concurrently(
        self,
        client: AsyncClient,
        db_session: AsyncSession,
        session_factory: async_sessionmaker[AsyncSession],
        authenticated_user: AuthenticatedUser,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Inject a competing write between the use case's read and its update.

        Relies on the use case reading through ``find_by_id``, and on
        ``session_factory`` sharing one connection (savepoint mode), so the
        competing session sees the user created by the fixture.
        """
        existing_user = authenticated_user.user
        original_find_by_id = SqlAlchemyUserRepository.find_by_id

        async def find_then_lose_the_race(
            repository: SqlAlchemyUserRepository, user_id: UserId
        ) -> User | None:
            user = await original_find_by_id(repository, user_id)
            await _commit_competing_write(session_factory, user_id.value)
            return user

        monkeypatch.setattr(
            SqlAlchemyUserRepository, "find_by_id", find_then_lose_the_race
        )

        response = await _put_rotation(client, authenticated_user.headers)

        assert response.status_code == HTTPStatus.CONFLICT
        assert response.json()["code"] == "USER_CONCURRENT_MODIFICATION"
        assert str(existing_user.id.value) not in response.text
        assert await _stored_token_hashes(db_session) == {
            _hash_of(authenticated_user.token)
        }


class TestCorruptedRecord:
    """A stored row that violates domain rules is a server fault, not a client one."""

    async def test_login_options_returns_500_and_logs_when_stored_user_is_corrupted(
        self,
        non_raising_client: AsyncClient,
        create_registered_user: Callable[..., Awaitable[User]],
        corrupt_user_record: Callable[[UserId], Awaitable[None]],
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        existing_user = await create_registered_user()
        await corrupt_user_record(existing_user.id)

        with caplog.at_level(logging.ERROR):
            response = await non_raising_client.post(
                "/auth/login-options",
                json={"username_hash": EXISTING_USER_LOOKUP_VALUE},
            )

        assert response.status_code == HTTPStatus.INTERNAL_SERVER_ERROR
        assert response.json()["code"] == "INTERNAL_SERVER_ERROR"
        assert "KdfConfiguration" not in response.text
        error_records = [r for r in caplog.records if r.levelno == logging.ERROR]
        assert len(error_records) == 1
        # The log carries the full traceback, including the chained cause.
        for sensitive_value in (
            *sensitive_values(existing_user),
            EXISTING_USER_LOOKUP_VALUE,
        ):
            assert sensitive_value not in caplog.text


class TestDatabaseUnavailable:
    """Every endpoint reports a lost database as 503, not as a generic 500."""

    @pytest.mark.parametrize(
        ("method", "path", "payload"),
        [
            ("POST", "/auth/login-options", {"username_hash": "a" * 42 + "A="}),
            (
                "POST",
                "/auth/login",
                {
                    "username_hash": "a" * 42 + "A=",
                    "authentication_key": DEFAULT_AUTHENTICATION_KEY,
                },
            ),
            ("POST", "/users", _valid_register_payload()),
            ("PUT", "/users/me/credentials", _valid_rotate_payload()),
            ("DELETE", "/auth/session", None),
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
        assert "SELECT 1" not in response.text
        assert "connection lost" not in response.text
