"""Integration tests of a login racing a credential rotation of the same user.

These tests need transactions that really run concurrently, which the shared
fixtures cannot give: they bind every session to one connection and roll it back
at the end. Here each unit of work gets its own connection and commits for real,
so the committed user is removed again once the test is over.
"""

import asyncio
import base64
from collections.abc import AsyncGenerator

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from babylon.auth.application.authenticate import (
    AuthenticateUser,
    AuthenticateUserCommandDTO,
)
from babylon.auth.application.authenticate_session import AuthenticatedSessionDTO
from babylon.auth.application.rotate_credentials import (
    RotateCredentials,
    RotateCredentialsCommandDTO,
)
from babylon.auth.domain.entities import User
from babylon.auth.domain.exceptions import InvalidCredentialsError
from babylon.auth.domain.value_objects import UsernameHash
from babylon.auth.infrastructure.crypto.hmac_authentication_verifier_deriver import (
    HmacAuthenticationVerifierDeriver,
)
from babylon.auth.infrastructure.crypto.hmac_username_indexer import HmacUsernameIndexer
from babylon.auth.infrastructure.crypto.sha256_session_token_service import (
    Sha256SessionTokenService,
)
from babylon.auth.infrastructure.database.uow import SqlAlchemyUnitOfWork
from babylon.auth.infrastructure.system_clock import SystemClock

from .factories import (
    DEFAULT_AUTHENTICATION_KEY,
    TEST_AUTH_PEPPER,
    SessionFactory,
    UserFactory,
    derive_test_verifier,
)

USERNAME_HASH = UsernameHash("MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8=")
USERNAME_PEPPER = b"u" * 32
NEW_AUTHENTICATION_KEY = base64.b64encode(b"N" * 32).decode()
NEW_SALT = base64.b64encode(b"T" * 32).decode()
SESSION_TOKEN_HASH = base64.b64encode(b"H" * 32).decode()
# Long enough for a rotation that is not blocked to finish, short enough to keep
# the suite fast.
BLOCKED_ROTATION_GRACE_SECONDS = 1.0


def _username_index_of_user() -> str:
    return (
        HmacUsernameIndexer(pepper=USERNAME_PEPPER).compute_index(USERNAME_HASH).value
    )


def _build_unit_of_work(
    session_factory: async_sessionmaker[AsyncSession],
) -> SqlAlchemyUnitOfWork:
    return SqlAlchemyUnitOfWork(session_factory=session_factory)


@pytest.fixture
def committing_session_factory(
    engine: AsyncEngine,
) -> async_sessionmaker[AsyncSession]:
    """Provide sessions on their own connections, whose commits are real."""
    return async_sessionmaker(bind=engine, expire_on_commit=False)


@pytest.fixture
async def committed_user(
    committing_session_factory: async_sessionmaker[AsyncSession],
) -> AsyncGenerator[User]:
    """Provide a stored user that logs in with the default Authentication Key."""
    user = UserFactory.build(
        username_index=_username_index_of_user(),
        authentication_key=DEFAULT_AUTHENTICATION_KEY,
    )
    async with _build_unit_of_work(committing_session_factory) as uow:
        await uow.users.add(user)
        await uow.commit()

    yield user

    # The user's sessions go with it: the database cascades the deletion.
    async with committing_session_factory() as db_session:
        await db_session.execute(
            text("DELETE FROM users WHERE id = :id"), {"id": user.id.value}
        )
        await db_session.commit()


def _rotate_credentials(
    session_factory: async_sessionmaker[AsyncSession],
) -> RotateCredentials:
    return RotateCredentials(
        _build_unit_of_work(session_factory),
        HmacAuthenticationVerifierDeriver(pepper=TEST_AUTH_PEPPER),
    )


def _session_of(user: User) -> AuthenticatedSessionDTO:
    return AuthenticatedSessionDTO(
        user_id=user.id.value, session_token_hash=SESSION_TOKEN_HASH
    )


def _rotation() -> RotateCredentialsCommandDTO:
    return RotateCredentialsCommandDTO(
        current_authentication_key=DEFAULT_AUTHENTICATION_KEY,
        new_salt=NEW_SALT,
        new_authentication_key=NEW_AUTHENTICATION_KEY,
        new_kdf_memory_kb=100000,
        new_kdf_iterations=4,
        new_kdf_parallelism=2,
    )


async def _count_sessions_of(
    session_factory: async_sessionmaker[AsyncSession], user: User
) -> int:
    async with session_factory() as db_session:
        result = await db_session.execute(
            text("SELECT count(*) FROM sessions WHERE user_id = :id"),
            {"id": user.id.value},
        )
        return int(result.scalar_one())


async def _stored_verifier_of(
    session_factory: async_sessionmaker[AsyncSession], user: User
) -> str:
    async with _build_unit_of_work(session_factory) as uow:
        stored = await uow.users.find_by_id(user.id)
    assert stored is not None
    return stored.authentication_verifier.value


@pytest.mark.asyncio
async def test_login_in_flight_during_a_rotation_does_not_outlive_it(
    committing_session_factory: async_sessionmaker[AsyncSession],
    committed_user: User,
) -> None:
    """The rotation waits for the login, so its revocation also sees the new session."""
    login_unit_of_work = _build_unit_of_work(committing_session_factory)
    rotation: asyncio.Task[None] | None = None

    try:
        async with login_unit_of_work as uow:
            # The login has read the user, and with it the verifier it will check.
            await uow.users.find_by_username_index_for_login(
                committed_user.username_index
            )

            rotation = asyncio.create_task(
                _rotate_credentials(committing_session_factory)(
                    _session_of(committed_user), _rotation()
                )
            )
            finished, _ = await asyncio.wait(
                {rotation}, timeout=BLOCKED_ROTATION_GRACE_SECONDS
            )
            assert not finished, "the rotation must wait for the login to end"

            await uow.sessions.add(SessionFactory.build(user_id=committed_user.id))
            await uow.commit()

        await rotation
    finally:
        if rotation is not None:
            # Lets an unfinished rotation end, so that no task or lock outlives
            # a failing test and blocks the cleanup of the user.
            await asyncio.gather(rotation, return_exceptions=True)

    assert await _count_sessions_of(committing_session_factory, committed_user) == 0
    assert (
        await _stored_verifier_of(committing_session_factory, committed_user)
        == derive_test_verifier(NEW_AUTHENTICATION_KEY).value
    )


@pytest.mark.asyncio
async def test_login_after_a_committed_rotation_fails_with_the_old_key(
    committing_session_factory: async_sessionmaker[AsyncSession],
    committed_user: User,
) -> None:
    """A login that reads the user after the rotation sees the new verifier."""
    await _rotate_credentials(committing_session_factory)(
        _session_of(committed_user), _rotation()
    )
    authenticate_user = AuthenticateUser(
        _build_unit_of_work(committing_session_factory),
        HmacAuthenticationVerifierDeriver(pepper=TEST_AUTH_PEPPER),
        HmacUsernameIndexer(pepper=USERNAME_PEPPER),
        Sha256SessionTokenService(),
        SystemClock(),
    )

    with pytest.raises(InvalidCredentialsError):
        await authenticate_user(
            AuthenticateUserCommandDTO(
                username_hash=USERNAME_HASH.value,
                authentication_key=DEFAULT_AUTHENTICATION_KEY,
            )
        )

    assert await _count_sessions_of(committing_session_factory, committed_user) == 0
