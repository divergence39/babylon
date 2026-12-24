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
    FakeFallbackSaltGenerator,
    FakeSessionTokenService,
    FakeUnitOfWork,
    FakeUsernameIndexer,
)

# What the client of the existing user sends to be found and to authenticate.
USERNAME_HASH = "MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8="
AUTHENTICATION_KEY = base64.b64encode(b"K" * 32).decode()
# A well-formed key that belongs to no user.
OTHER_AUTHENTICATION_KEY = base64.b64encode(b"O" * 32).decode()


@pytest.fixture
def uow() -> FakeUnitOfWork:
    return FakeUnitOfWork()


@pytest.fixture
def salt_generator() -> FakeFallbackSaltGenerator:
    return FakeFallbackSaltGenerator()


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


@pytest.fixture
async def existing_user(uow: FakeUnitOfWork) -> User:
    """Provide a stored user, found under the index of ``USERNAME_HASH``."""
    # Its own doubles: the ones of the use case record only the use case's calls.
    user = User(
        id=UserId(uuid.uuid7()),
        version=AggregateVersion(1),
        username_index=FakeUsernameIndexer().compute_index(UsernameHash(USERNAME_HASH)),
        salt=MasterPasswordSalt(base64.b64encode(b"B" * 32).decode()),
        authentication_verifier=FakeAuthenticationVerifierDeriver().derive_verifier(
            AuthenticationKey(AUTHENTICATION_KEY)
        ),
        # No parameter has its default value, which is what an unknown user is given.
        kdf_configuration=KdfConfiguration("argon2id", 131_072, 5, 8),
    )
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
    issue the same tokens again, and a login would fail on a duplicate token hash.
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
