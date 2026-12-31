from collections.abc import AsyncGenerator, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import NamedTuple, Protocol

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from babylon.auth.domain.entities import User
from babylon.auth.domain.value_objects import UsernameIndex
from babylon.auth.infrastructure.crypto.hmac_authentication_verifier_deriver import (
    HmacAuthenticationVerifierDeriver,
)
from babylon.auth.infrastructure.crypto.hmac_fallback_salt_generator import (
    HmacFallbackSaltGenerator,
)
from babylon.auth.infrastructure.crypto.hmac_username_indexer import HmacUsernameIndexer
from babylon.auth.infrastructure.database.uow import SqlAlchemyUnitOfWork
from babylon.auth.presentation.dependencies import (
    get_authentication_verifier_deriver,
    get_clock,
    get_fallback_salt_generator,
    get_uow,
    get_username_indexer,
)
from babylon.main import app
from babylon.shared.infrastructure.rate_limiter import RateLimiter
from tests.fake_clock import FakeClock, FakeMonotonicClock
from tests.integration.factories import (
    DEFAULT_AUTHENTICATION_KEY,
    EXISTING_USER_LOOKUP_VALUE,
    TEST_AUTH_PEPPER,
    TEST_USERNAME_PEPPER,
    UserFactory,
    compute_test_username_index,
)
from tests.integration.persistence import store_user

from .api_requests import bearer, post_login

TEST_FALLBACK_SALT_KEY = b"k" * 32


@asynccontextmanager
async def api_client(
    session_factory: Callable[[], AsyncSession],
    *,
    raise_app_exceptions: bool = True,
    rate_limit_clock: FakeMonotonicClock | None = None,
) -> AsyncGenerator[AsyncClient]:
    """Open a client of the application, storing through the given sessions.

    The dependencies that need the lifespan, which ASGITransport skips, are
    replaced while the client is open. Each client has a rate limiter of its own,
    so that no request counts toward the limits of another client. Its time moves
    only when a test advances ``rate_limit_clock``. The limiter lives in the state
    shared by the application, so only one client can be open at a time.
    """
    app.state.rate_limiter = RateLimiter(rate_limit_clock or FakeMonotonicClock())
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
        ) as opened_client:
            yield opened_client
    finally:
        app.dependency_overrides.clear()
        del app.state.rate_limiter


@pytest.fixture
def rate_limit_clock() -> FakeMonotonicClock:
    """Provide the clock of the rate limits of ``client``."""
    return FakeMonotonicClock()


@pytest.fixture
async def client(
    session_factory: async_sessionmaker[AsyncSession],
    rate_limit_clock: FakeMonotonicClock,
) -> AsyncGenerator[AsyncClient]:
    """Provide a client of the application, storing in the test database."""
    async with api_client(
        session_factory, rate_limit_clock=rate_limit_clock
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


_EXISTING_USER_INDEX = compute_test_username_index(EXISTING_USER_LOOKUP_VALUE)


class CreateRegisteredUser(Protocol):
    """Stores a user, by default one that logs in with EXISTING_USER_LOOKUP_VALUE."""

    async def __call__(
        self, *, user_id: str = ..., username_index: str | UsernameIndex = ...
    ) -> User: ...


@pytest.fixture
def create_registered_user(uow: SqlAlchemyUnitOfWork) -> CreateRegisteredUser:
    async def _create(
        *,
        user_id: str | None = None,
        username_index: str | UsernameIndex = _EXISTING_USER_INDEX,
    ) -> User:
        user = UserFactory.build(user_id=user_id, username_index=username_index)
        await store_user(uow, user)
        return user

    return _create


class AuthenticatedUser(NamedTuple):
    """A registered user with an open session, as a client that logged in."""

    user: User
    token: str
    headers: dict[str, str]


@pytest.fixture
async def authenticated_user(
    client: AsyncClient,
    create_registered_user: CreateRegisteredUser,
    clock: FakeClock,  # noqa: ARG001
) -> AuthenticatedUser:
    """Provide a registered user who logged in through the real endpoint.

    It requests the clock only to install it first, so that the login is always
    stamped by the clock the test controls, whatever the order of the test's
    parameters.
    """
    user = await create_registered_user()
    login = await post_login(
        client, EXISTING_USER_LOOKUP_VALUE, DEFAULT_AUTHENTICATION_KEY
    )
    token = login.json()["session_token"]
    return AuthenticatedUser(user=user, token=token, headers=bearer(token))
