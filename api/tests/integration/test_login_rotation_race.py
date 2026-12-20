"""Integration tests of concurrent units of work on the same user.

These tests need transactions that really run concurrently, which the shared
fixtures cannot give: they bind every session to one connection and roll it back
at the end. Here each unit of work gets its own connection and commits for real,
so the committed user is removed again once the test is over.

Every scenario drives the real use cases and holds one transaction at a pause point,
while a competitor starts. There are two pause points, because each reveals something
the other cannot:

- right after the reserving read of the user: the transaction holds the reservation
  and nothing else, and will ask for more locks once released. This is where a
  reservation that is too weak, or a deadlock between the locks of the user and those
  of its sessions, shows up;
- just before the commit: the transaction has done all its work and holds all its
  locks, so a competitor must wait for the whole unit of work.

A scenario that expects a wait checks in the database that the competitor is blocked
by the paused transaction, rather than guessing with a delay.
"""

import asyncio
import base64
from collections.abc import AsyncGenerator, Coroutine
from datetime import UTC, datetime, timedelta
from enum import Enum, auto
from types import TracebackType
from typing import Any, Self

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from babylon.auth.application.authenticate import (
    AuthenticateUser,
    AuthenticateUserCommandDTO,
)
from babylon.auth.application.authenticate_session import (
    AuthenticatedSessionDTO,
    AuthenticateSession,
    AuthenticateSessionQueryDTO,
)
from babylon.auth.application.get_login_options import (
    GetLoginOptions,
    GetLoginOptionsQueryDTO,
)
from babylon.auth.application.ports import IClock
from babylon.auth.application.rotate_credentials import (
    RotateCredentials,
    RotateCredentialsCommandDTO,
)
from babylon.auth.domain.entities import SESSION_IDLE_TIMEOUT, User
from babylon.auth.domain.exceptions import InvalidCredentialsError
from babylon.auth.domain.value_objects import (
    SessionToken,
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
from babylon.auth.infrastructure.crypto.hmac_username_indexer import HmacUsernameIndexer
from babylon.auth.infrastructure.crypto.sha256_session_token_service import (
    Sha256SessionTokenService,
)
from babylon.auth.infrastructure.database.repositories import SqlAlchemyUserRepository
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
# The rotation only uses the user of its session, so the hash need not be stored.
SESSION_TOKEN_HASH = base64.b64encode(b"H" * 32).decode()
OTHER_NEW_AUTHENTICATION_KEY = base64.b64encode(b"O" * 32).decode()
FALLBACK_SALT_KEY = b"k" * 32
# Waiting for a lock is detected within a few milliseconds; the bound only keeps
# a missing wait from hanging the test.
LOCK_WAIT_DEADLINE_SECONDS = 5.0
LOCK_POLL_INTERVAL_SECONDS = 0.02
# A paused unit of work that nobody released ends instead of holding its locks.
PAUSE_DEADLINE_SECONDS = 30.0


def _username_index_of_user() -> str:
    return (
        HmacUsernameIndexer(pepper=USERNAME_PEPPER).compute_index(USERNAME_HASH).value
    )


def _build_unit_of_work(
    session_factory: async_sessionmaker[AsyncSession],
) -> SqlAlchemyUnitOfWork:
    return SqlAlchemyUnitOfWork(session_factory=session_factory)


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


class PausePoint(Enum):
    """Where a paused unit of work stops."""

    AFTER_RESERVATION = auto()
    BEFORE_COMMIT = auto()


class PausingUnitOfWork(SqlAlchemyUnitOfWork):
    """A unit of work that stops at a pause point until it is released."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        pause_point: PausePoint,
    ) -> None:
        super().__init__(session_factory=session_factory)
        self._pause_point = pause_point
        self.paused = asyncio.Event()
        self.release = asyncio.Event()
        self.backend_pid: int | None = None

    async def __aenter__(self) -> Self:
        await super().__aenter__()
        if self._pause_point is PausePoint.AFTER_RESERVATION:
            self._users = _PausingUserRepository(self._get_session(), self)
        return self

    async def commit(self) -> None:
        """Commit, first stopping if this is the pause point."""
        if self._pause_point is PausePoint.BEFORE_COMMIT:
            await self.pause()
        await super().commit()

    async def pause(self) -> None:
        """Stop, holding every lock taken so far, until released."""
        # Recorded so that a competitor can be proven to wait for this backend.
        result = await self._get_session().execute(text("SELECT pg_backend_pid()"))
        self.backend_pid = int(result.scalar_one())
        self.paused.set()
        await asyncio.wait_for(self.release.wait(), timeout=PAUSE_DEADLINE_SECONDS)


class _PausingUserRepository(SqlAlchemyUserRepository):
    """Stops its unit of work right after a reserving read."""

    def __init__(self, session: AsyncSession, unit_of_work: PausingUnitOfWork) -> None:
        super().__init__(session)
        self._unit_of_work = unit_of_work

    async def find_by_id_for_update(self, id: UserId) -> User | None:
        """Reserve the user by identity, then pause."""
        user = await super().find_by_id_for_update(id)
        await self._unit_of_work.pause()
        return user

    async def find_by_username_index_for_update(
        self, username_index: UsernameIndex
    ) -> User | None:
        """Reserve the user by username index, then pause."""
        user = await super().find_by_username_index_for_update(username_index)
        await self._unit_of_work.pause()
        return user


class Scenario:
    """Runs use cases concurrently and always lets them end, whatever the outcome."""

    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self.session_factory = session_factory
        self._tasks: list[asyncio.Task[Any]] = []
        self._pausing_units_of_work: list[PausingUnitOfWork] = []

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        # Releasing and gathering here, whatever failed in the test, keeps a task
        # or a lock from outliving it and blocking the cleanup of the user.
        for unit_of_work in self._pausing_units_of_work:
            unit_of_work.release.set()
        await asyncio.gather(*self._tasks, return_exceptions=True)

    def pausing_unit_of_work(self, pause_point: PausePoint) -> PausingUnitOfWork:
        """Build a unit of work that stops at the given point."""
        unit_of_work = PausingUnitOfWork(self.session_factory, pause_point)
        self._pausing_units_of_work.append(unit_of_work)
        return unit_of_work

    def start[Result](
        self, use_case_call: Coroutine[Any, Any, Result]
    ) -> asyncio.Task[Result]:
        """Run a use case call in the background."""
        task = asyncio.create_task(use_case_call)
        self._tasks.append(task)
        return task

    async def start_until_paused[Result](
        self,
        unit_of_work: PausingUnitOfWork,
        use_case_call: Coroutine[Any, Any, Result],
    ) -> asyncio.Task[Result]:
        """Run a use case call in the background until its unit of work pauses."""
        task = self.start(use_case_call)
        paused = asyncio.create_task(unit_of_work.paused.wait())
        try:
            await asyncio.wait(
                {task, paused},
                timeout=PAUSE_DEADLINE_SECONDS,
                return_when=asyncio.FIRST_COMPLETED,
            )
        finally:
            paused.cancel()
        assert unit_of_work.paused.is_set(), (
            f"the use case did not reach its pause point: {_outcome_of(task)}"
        )
        return task


def _outcome_of(task: asyncio.Future[Any]) -> str:
    if not task.done():
        return "still running"
    if task.cancelled():
        return "cancelled"
    error = task.exception()
    return "completed" if error is None else f"failed with {error!r}"


async def _wait_until_blocked_by(
    session_factory: async_sessionmaker[AsyncSession],
    task: asyncio.Future[Any],
    blocker: PausingUnitOfWork,
) -> None:
    """Wait until a backend waits for a lock held by the paused unit of work.

    Asking the database who blocks whom proves that ``task`` waits for the
    transaction it should wait for, and not for something else. It also replaces a
    fixed delay, which would be too short to prove a wait or wasted time when the
    wait is detected at once.
    """
    assert blocker.backend_pid is not None, "the blocker has not paused"
    deadline = asyncio.get_running_loop().time() + LOCK_WAIT_DEADLINE_SECONDS
    while True:
        assert not task.done(), (
            f"the use case should wait for a lock, but it ended: {_outcome_of(task)}"
        )
        if await _is_any_backend_blocked_by(session_factory, blocker.backend_pid):
            return
        assert asyncio.get_running_loop().time() < deadline, (
            "no backend is waiting for the paused transaction"
        )
        await asyncio.sleep(LOCK_POLL_INTERVAL_SECONDS)


async def _is_any_backend_blocked_by(
    session_factory: async_sessionmaker[AsyncSession], blocker_pid: int
) -> bool:
    async with session_factory() as db_session:
        result = await db_session.execute(
            text(
                "SELECT count(*) FROM pg_stat_activity "
                "WHERE datname = current_database() "
                "AND :blocker_pid = ANY(pg_blocking_pids(pid))"
            ),
            {"blocker_pid": blocker_pid},
        )
        return int(result.scalar_one()) > 0


class _FixedClock(IClock):
    """A clock stopped at one instant, to place requests on either side of a limit."""

    def __init__(self, now: datetime) -> None:
        self._now = now

    def now(self) -> datetime:
        return self._now


def _authenticate_user(
    unit_of_work: SqlAlchemyUnitOfWork, clock: IClock | None = None
) -> AuthenticateUser:
    return AuthenticateUser(
        unit_of_work,
        HmacAuthenticationVerifierDeriver(pepper=TEST_AUTH_PEPPER),
        HmacUsernameIndexer(pepper=USERNAME_PEPPER),
        Sha256SessionTokenService(),
        clock or SystemClock(),
    )


def _login(
    authentication_key: str = DEFAULT_AUTHENTICATION_KEY,
) -> AuthenticateUserCommandDTO:
    return AuthenticateUserCommandDTO(
        username_hash=USERNAME_HASH.value, authentication_key=authentication_key
    )


def _rotate_credentials(unit_of_work: SqlAlchemyUnitOfWork) -> RotateCredentials:
    return RotateCredentials(
        unit_of_work, HmacAuthenticationVerifierDeriver(pepper=TEST_AUTH_PEPPER)
    )


def _get_login_options(unit_of_work: SqlAlchemyUnitOfWork) -> GetLoginOptions:
    return GetLoginOptions(
        unit_of_work,
        HmacFallbackSaltGenerator(key=FALLBACK_SALT_KEY),
        HmacUsernameIndexer(pepper=USERNAME_PEPPER),
    )


def _authenticate_session(
    unit_of_work: SqlAlchemyUnitOfWork, clock: IClock | None = None
) -> AuthenticateSession:
    return AuthenticateSession(
        unit_of_work, Sha256SessionTokenService(), clock or SystemClock()
    )


def _session_of(user: User) -> AuthenticatedSessionDTO:
    return AuthenticatedSessionDTO(
        user_id=user.id.value, session_token_hash=SESSION_TOKEN_HASH
    )


def _rotation(
    new_authentication_key: str = NEW_AUTHENTICATION_KEY,
) -> RotateCredentialsCommandDTO:
    return RotateCredentialsCommandDTO(
        current_authentication_key=DEFAULT_AUTHENTICATION_KEY,
        new_salt=NEW_SALT,
        new_authentication_key=new_authentication_key,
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


async def _store_session_due_for_use_recording(
    session_factory: async_sessionmaker[AsyncSession], user: User
) -> SessionToken:
    """Store a live session whose next use will be recorded, and return its token."""
    tokens = Sha256SessionTokenService()
    token = tokens.generate_token()
    now = datetime.now(UTC)
    # Last used long enough ago for the use to be recorded, and not yet idle-expired.
    session = SessionFactory.build(
        user_id=user.id,
        token_hash=tokens.hash_token(token),
        issued_at=now - timedelta(minutes=10),
        last_used_at=now - timedelta(minutes=5),
    )
    async with _build_unit_of_work(session_factory) as uow:
        await uow.sessions.add(session)
        await uow.commit()
    return token


@pytest.mark.asyncio
async def test_a_rotation_waits_for_a_login_in_flight_and_revokes_its_session(
    committing_session_factory: async_sessionmaker[AsyncSession],
    committed_user: User,
) -> None:
    """The rotation waits for the login, so its revocation also sees the new session."""
    async with Scenario(committing_session_factory) as scenario:
        login_unit_of_work = scenario.pausing_unit_of_work(PausePoint.BEFORE_COMMIT)
        login = await scenario.start_until_paused(
            login_unit_of_work, _authenticate_user(login_unit_of_work)(_login())
        )
        rotation = scenario.start(
            _rotate_credentials(_build_unit_of_work(committing_session_factory))(
                _session_of(committed_user), _rotation()
            )
        )

        await _wait_until_blocked_by(
            committing_session_factory, rotation, login_unit_of_work
        )
        login_unit_of_work.release.set()
        await login
        await rotation

    assert await _count_sessions_of(committing_session_factory, committed_user) == 0
    assert (
        await _stored_verifier_of(committing_session_factory, committed_user)
        == derive_test_verifier(NEW_AUTHENTICATION_KEY).value
    )


@pytest.mark.asyncio
async def test_a_login_waits_for_a_rotation_in_flight_and_then_fails_with_the_old_key(
    committing_session_factory: async_sessionmaker[AsyncSession],
    committed_user: User,
) -> None:
    """The login reads the user as the rotation left it, so the old key is refused."""
    async with Scenario(committing_session_factory) as scenario:
        rotation_unit_of_work = scenario.pausing_unit_of_work(PausePoint.BEFORE_COMMIT)
        rotation = await scenario.start_until_paused(
            rotation_unit_of_work,
            _rotate_credentials(rotation_unit_of_work)(
                _session_of(committed_user), _rotation()
            ),
        )
        login = scenario.start(
            _authenticate_user(_build_unit_of_work(committing_session_factory))(
                _login()
            )
        )

        await _wait_until_blocked_by(
            committing_session_factory, login, rotation_unit_of_work
        )
        rotation_unit_of_work.release.set()
        await rotation
        with pytest.raises(InvalidCredentialsError):
            await login

    assert await _count_sessions_of(committing_session_factory, committed_user) == 0


@pytest.mark.asyncio
async def test_a_login_waits_for_another_login_of_the_same_user(
    committing_session_factory: async_sessionmaker[AsyncSession],
    committed_user: User,
) -> None:
    """Two logins of one user are serialized: the second waits for the first to end."""
    async with Scenario(committing_session_factory) as scenario:
        first_unit_of_work = scenario.pausing_unit_of_work(PausePoint.BEFORE_COMMIT)
        first_login = await scenario.start_until_paused(
            first_unit_of_work, _authenticate_user(first_unit_of_work)(_login())
        )
        second_login = scenario.start(
            _authenticate_user(_build_unit_of_work(committing_session_factory))(
                _login()
            )
        )

        await _wait_until_blocked_by(
            committing_session_factory, second_login, first_unit_of_work
        )
        first_unit_of_work.release.set()
        await first_login
        await second_login

    assert await _count_sessions_of(committing_session_factory, committed_user) == 2


@pytest.mark.asyncio
async def test_a_rotation_waits_for_another_rotation_and_then_fails_with_the_old_key(
    committing_session_factory: async_sessionmaker[AsyncSession],
    committed_user: User,
) -> None:
    """The second rotation reads the credentials the first one left, not stale ones."""
    async with Scenario(committing_session_factory) as scenario:
        first_unit_of_work = scenario.pausing_unit_of_work(PausePoint.BEFORE_COMMIT)
        first_rotation = await scenario.start_until_paused(
            first_unit_of_work,
            _rotate_credentials(first_unit_of_work)(
                _session_of(committed_user), _rotation()
            ),
        )
        second_rotation = scenario.start(
            _rotate_credentials(_build_unit_of_work(committing_session_factory))(
                _session_of(committed_user), _rotation(OTHER_NEW_AUTHENTICATION_KEY)
            )
        )

        await _wait_until_blocked_by(
            committing_session_factory, second_rotation, first_unit_of_work
        )
        first_unit_of_work.release.set()
        await first_rotation
        with pytest.raises(InvalidCredentialsError):
            await second_rotation

    assert (
        await _stored_verifier_of(committing_session_factory, committed_user)
        == derive_test_verifier(NEW_AUTHENTICATION_KEY).value
    )


@pytest.mark.asyncio
async def test_two_rotations_reserving_at_once_are_serialized(
    committing_session_factory: async_sessionmaker[AsyncSession],
    committed_user: User,
) -> None:
    """A rotation that has only reserved the user already keeps another one waiting.

    Paused before it changes anything, the first rotation holds nothing but the
    reservation, so a reservation that two transactions could hold at once would
    let the second one through.
    """
    async with Scenario(committing_session_factory) as scenario:
        first_unit_of_work = scenario.pausing_unit_of_work(PausePoint.AFTER_RESERVATION)
        first_rotation = await scenario.start_until_paused(
            first_unit_of_work,
            _rotate_credentials(first_unit_of_work)(
                _session_of(committed_user), _rotation()
            ),
        )
        second_rotation = scenario.start(
            _rotate_credentials(_build_unit_of_work(committing_session_factory))(
                _session_of(committed_user), _rotation(OTHER_NEW_AUTHENTICATION_KEY)
            )
        )

        await _wait_until_blocked_by(
            committing_session_factory, second_rotation, first_unit_of_work
        )
        first_unit_of_work.release.set()
        await first_rotation
        with pytest.raises(InvalidCredentialsError):
            await second_rotation

    assert (
        await _stored_verifier_of(committing_session_factory, committed_user)
        == derive_test_verifier(NEW_AUTHENTICATION_KEY).value
    )


@pytest.mark.asyncio
async def test_a_rotation_during_a_login_cleaning_expired_sessions_does_not_deadlock(
    committing_session_factory: async_sessionmaker[AsyncSession],
    committed_user: User,
) -> None:
    """The login and the rotation both lock the user first, then the sessions.

    The login, paused after its reservation, still has to delete the expired session
    that the rotation also deletes. Were the rotation to lock sessions before the
    user, each would hold what the other waits for.
    """
    long_ago = datetime.now(UTC) - timedelta(days=1)
    async with _build_unit_of_work(committing_session_factory) as uow:
        await uow.sessions.add(
            SessionFactory.build(
                user_id=committed_user.id, issued_at=long_ago, last_used_at=long_ago
            )
        )
        await uow.commit()

    async with Scenario(committing_session_factory) as scenario:
        login_unit_of_work = scenario.pausing_unit_of_work(PausePoint.AFTER_RESERVATION)
        login = await scenario.start_until_paused(
            login_unit_of_work, _authenticate_user(login_unit_of_work)(_login())
        )
        rotation = scenario.start(
            _rotate_credentials(_build_unit_of_work(committing_session_factory))(
                _session_of(committed_user), _rotation()
            )
        )

        await _wait_until_blocked_by(
            committing_session_factory, rotation, login_unit_of_work
        )
        login_unit_of_work.release.set()
        await login
        await rotation

    assert await _count_sessions_of(committing_session_factory, committed_user) == 0


@pytest.mark.asyncio
async def test_login_options_do_not_wait_for_a_rotation_in_flight(
    committing_session_factory: async_sessionmaker[AsyncSession],
    committed_user: User,
) -> None:
    """A plain read neither waits for the rotation nor sees its uncommitted changes."""
    async with Scenario(committing_session_factory) as scenario:
        rotation_unit_of_work = scenario.pausing_unit_of_work(PausePoint.BEFORE_COMMIT)
        await scenario.start_until_paused(
            rotation_unit_of_work,
            _rotate_credentials(rotation_unit_of_work)(
                _session_of(committed_user), _rotation()
            ),
        )

        # A wait would end in a lock-timeout error, as the rotation is still paused.
        options = await _get_login_options(
            _build_unit_of_work(committing_session_factory)
        )(GetLoginOptionsQueryDTO(username_hash=USERNAME_HASH.value))

    # Documents what is returned: the absence of a wait is what the test proves.
    assert options.salt == committed_user.salt.value


@pytest.mark.asyncio
async def test_a_request_of_a_session_revoked_by_a_rotation_in_flight_waits_for_it(
    committing_session_factory: async_sessionmaker[AsyncSession],
    committed_user: User,
) -> None:
    """A request recording its use waits for the rotation that deletes its session."""
    token = await _store_session_due_for_use_recording(
        committing_session_factory, committed_user
    )

    async with Scenario(committing_session_factory) as scenario:
        rotation_unit_of_work = scenario.pausing_unit_of_work(PausePoint.BEFORE_COMMIT)
        rotation = await scenario.start_until_paused(
            rotation_unit_of_work,
            _rotate_credentials(rotation_unit_of_work)(
                _session_of(committed_user), _rotation()
            ),
        )
        request = scenario.start(
            _authenticate_session(_build_unit_of_work(committing_session_factory))(
                AuthenticateSessionQueryDTO(session_token=token.value)
            )
        )

        await _wait_until_blocked_by(
            committing_session_factory, request, rotation_unit_of_work
        )
        rotation_unit_of_work.release.set()
        await rotation
        authenticated = await request

    # Pins an accepted limit: a request already in flight when its session is
    # revoked is not refused. Tracked for the vault ADR; invert this assertion if
    # that ADR closes the limit.
    assert authenticated.user_id == committed_user.id.value
    assert await _count_sessions_of(committing_session_factory, committed_user) == 0


@pytest.mark.asyncio
async def test_a_rotation_waits_for_a_request_recording_a_use_and_revokes_its_session(
    committing_session_factory: async_sessionmaker[AsyncSession],
    committed_user: User,
) -> None:
    """The rotation waits for the row the request has updated, then deletes it."""
    token = await _store_session_due_for_use_recording(
        committing_session_factory, committed_user
    )

    async with Scenario(committing_session_factory) as scenario:
        request_unit_of_work = scenario.pausing_unit_of_work(PausePoint.BEFORE_COMMIT)
        request = await scenario.start_until_paused(
            request_unit_of_work,
            _authenticate_session(request_unit_of_work)(
                AuthenticateSessionQueryDTO(session_token=token.value)
            ),
        )
        rotation = scenario.start(
            _rotate_credentials(_build_unit_of_work(committing_session_factory))(
                _session_of(committed_user), _rotation()
            )
        )

        await _wait_until_blocked_by(
            committing_session_factory, rotation, request_unit_of_work
        )
        request_unit_of_work.release.set()
        await request
        await rotation

    assert await _count_sessions_of(committing_session_factory, committed_user) == 0


@pytest.mark.asyncio
async def test_a_login_does_not_delete_a_session_whose_use_is_being_recorded(
    committing_session_factory: async_sessionmaker[AsyncSession],
    committed_user: User,
) -> None:
    """A session used just before the idle timeout survives a login judging it idle.

    The request, by its clock, finds the session still valid and records a use. The
    login, a moment later by its clock, has read the old last use and judges the
    session expired. Its deletion waits for the request and must then find the
    session changed, so a session in progress is never lost.
    """
    limit = datetime.now(UTC)
    tokens = Sha256SessionTokenService()
    token = tokens.generate_token()
    stored = SessionFactory.build(
        user_id=committed_user.id,
        token_hash=tokens.hash_token(token),
        issued_at=limit - timedelta(minutes=30),
        last_used_at=limit - SESSION_IDLE_TIMEOUT,
    )
    async with _build_unit_of_work(committing_session_factory) as uow:
        await uow.sessions.add(stored)
        await uow.commit()
    request_clock = _FixedClock(limit - timedelta(seconds=1))
    login_clock = _FixedClock(limit + timedelta(seconds=1))
    assert not stored.is_expired(request_clock.now())
    assert stored.is_expired(login_clock.now())

    async with Scenario(committing_session_factory) as scenario:
        request_unit_of_work = scenario.pausing_unit_of_work(PausePoint.BEFORE_COMMIT)
        request = await scenario.start_until_paused(
            request_unit_of_work,
            _authenticate_session(request_unit_of_work, request_clock)(
                AuthenticateSessionQueryDTO(session_token=token.value)
            ),
        )
        login = scenario.start(
            _authenticate_user(
                _build_unit_of_work(committing_session_factory), login_clock
            )(_login())
        )

        await _wait_until_blocked_by(
            committing_session_factory, login, request_unit_of_work
        )
        request_unit_of_work.release.set()
        await request
        await login

    async with _build_unit_of_work(committing_session_factory) as uow:
        survivor = await uow.sessions.find_by_token_hash(stored.token_hash)
    assert survivor is not None
    assert survivor.last_used_at == request_clock.now()
    # The login's own session was opened too: the expired one was kept, not replaced.
    assert await _count_sessions_of(committing_session_factory, committed_user) == 2


@pytest.mark.asyncio
async def test_login_after_a_committed_rotation_fails_with_the_old_key(
    committing_session_factory: async_sessionmaker[AsyncSession],
    committed_user: User,
) -> None:
    """A login that reads the user after the rotation sees the new verifier."""
    await _rotate_credentials(_build_unit_of_work(committing_session_factory))(
        _session_of(committed_user), _rotation()
    )

    with pytest.raises(InvalidCredentialsError):
        await _authenticate_user(_build_unit_of_work(committing_session_factory))(
            _login()
        )

    assert await _count_sessions_of(committing_session_factory, committed_user) == 0
