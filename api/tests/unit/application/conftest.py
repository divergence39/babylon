import base64
import uuid
from datetime import timedelta
from typing import Protocol

import pytest

from babylon.auth.domain.entities import Session, User
from babylon.auth.domain.value_objects import (
    AggregateVersion,
    AuthenticationKey,
    KdfConfiguration,
    MasterPasswordSalt,
    SessionToken,
    UserId,
    UsernameHash,
)
from tests.fake_clock import FakeClock

from .fakes import (
    FakeAuthenticationVerifierDeriver,
    FakeSessionTokenService,
    FakeUnitOfWork,
    FakeUsernameIndexer,
    StubFallbackSaltGenerator,
)

USERNAME_HASH = "MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8="
AUTHENTICATION_KEY = base64.b64encode(b"K" * 32).decode()
OTHER_AUTHENTICATION_KEY = base64.b64encode(b"O" * 32).decode()
DEFAULT_SALT = base64.b64encode(b"B" * 32).decode()


@pytest.fixture
def authentication_key() -> str:
    """The key the users built by ``user_factory`` authenticate with."""
    return AUTHENTICATION_KEY


@pytest.fixture
def other_authentication_key() -> str:
    """A well-formed key that belongs to no user built by ``user_factory``."""
    return OTHER_AUTHENTICATION_KEY


@pytest.fixture
def uow() -> FakeUnitOfWork:
    return FakeUnitOfWork()


@pytest.fixture
def salt_generator() -> StubFallbackSaltGenerator:
    return StubFallbackSaltGenerator()


@pytest.fixture
def verifier_deriver() -> FakeAuthenticationVerifierDeriver:
    return FakeAuthenticationVerifierDeriver()


@pytest.fixture
def username_indexer() -> FakeUsernameIndexer:
    return FakeUsernameIndexer()


@pytest.fixture
def session_token_service() -> FakeSessionTokenService:
    return FakeSessionTokenService()


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


class BuildUser(Protocol):
    def __call__(
        self, username_hash: str, salt: str = ..., kdf_mem: int = ...
    ) -> User: ...


@pytest.fixture
def user_factory(
    authentication_key: str, username_indexer: FakeUsernameIndexer
) -> BuildUser:
    """Build a user stored under the index of the given lookup value."""
    # A separate deriver, so the one injected in the use case only records the
    # calls made by the use case itself.
    verifier = FakeAuthenticationVerifierDeriver().derive_verifier(
        AuthenticationKey(authentication_key)
    )

    def _create_user(
        username_hash: str, salt: str = DEFAULT_SALT, kdf_mem: int = 65536
    ) -> User:
        username_index = username_indexer.compute_index(UsernameHash(username_hash))
        # Only the use case under test may be observed calling the indexer.
        username_indexer.calls.clear()
        return User(
            id=UserId(uuid.uuid7()),
            version=AggregateVersion(1),
            username_index=username_index,
            salt=MasterPasswordSalt(salt),
            authentication_verifier=verifier,
            kdf_configuration=KdfConfiguration("argon2id", kdf_mem, 3, 4),
        )

    return _create_user


@pytest.fixture
async def existing_user(uow: FakeUnitOfWork, user_factory: BuildUser) -> User:
    """Provide a stored user, found under the index of ``USERNAME_HASH``."""
    user = user_factory(USERNAME_HASH)
    await uow.users.add(user)
    await uow.commit()
    return user


class StoreSession(Protocol):
    async def __call__(
        self,
        *,
        user_id: UserId | None = ...,
        issued_ago: timedelta | None = ...,
        last_used_ago: timedelta = ...,
    ) -> tuple[SessionToken, Session]: ...


@pytest.fixture
def store_session(
    uow: FakeUnitOfWork,
    session_token_service: FakeSessionTokenService,
    clock: FakeClock,
) -> StoreSession:
    """Store a session issued and last used the given time ago; return its token.

    The token comes from the service injected in the use case: a second one would
    issue the same tokens again, and a login would overwrite the stored session.
    """

    async def _store(
        *,
        user_id: UserId | None = None,
        issued_ago: timedelta | None = None,
        last_used_ago: timedelta = timedelta(0),
    ) -> tuple[SessionToken, Session]:
        # A session is never last used before it was issued.
        if issued_ago is None:
            issued_ago = last_used_ago + timedelta(minutes=5)
        token = session_token_service.generate_token()
        session = Session(
            token_hash=session_token_service.hash_token(token),
            user_id=user_id or UserId(uuid.uuid7()),
            issued_at=clock.now() - issued_ago,
            last_used_at=clock.now() - last_used_ago,
        )
        await uow.sessions.add(session)
        await uow.commit()
        return token, session

    return _store
