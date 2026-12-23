"""Integration tests of session persistence through the Unit of Work."""

from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from babylon.auth.domain.entities import (
    SESSION_ABSOLUTE_LIFETIME,
    Session,
    User,
)
from babylon.auth.infrastructure.database.uow import (
    SqlAlchemyUnitOfWork,
    UnitOfWorkNotEnteredError,
)
from babylon.shared.domain.exceptions import DomainValidationError
from babylon.shared.infrastructure.database.exceptions import CorruptedRecordError

from .factories import (
    NEWLINE_IN_PLACE_OF_PADDING,
    OTHER_USER_ID,
    OTHER_USERNAME_INDEX,
    SessionFactory,
    UserFactory,
)
from .persistence import store_sessions, store_user

ISSUED_AT = SessionFactory.DEFAULT_ISSUED_AT


type _FindSession = Callable[[SqlAlchemyUnitOfWork, Session], Awaitable[object]]

_SESSION_FINDERS: dict[str, _FindSession] = {
    "find_by_token_hash": lambda uow, session: uow.sessions.find_by_token_hash(
        session.token_hash
    ),
    "find_all_of_user": lambda uow, session: uow.sessions.find_all_of_user(
        session.user_id
    ),
}


async def _stored_session(
    uow: SqlAlchemyUnitOfWork, session: Session
) -> Session | None:
    async with uow:
        return await uow.sessions.find_by_token_hash(session.token_hash)


@pytest.fixture
async def user(uow: SqlAlchemyUnitOfWork) -> User:
    """Provide a stored user that sessions can belong to."""
    stored_user = UserFactory.build()
    await store_user(uow, stored_user)
    return stored_user


@pytest.fixture
async def other_user(uow: SqlAlchemyUnitOfWork) -> User:
    """Provide a second stored user, whose sessions belong to someone else."""
    stored_user = UserFactory.build(
        user_id=OTHER_USER_ID, username_index=OTHER_USERNAME_INDEX
    )
    await store_user(uow, stored_user)
    return stored_user


async def test_an_added_session_is_found_with_all_its_state(
    uow: SqlAlchemyUnitOfWork, user: User
) -> None:
    session = SessionFactory.build(
        user_id=user.id,
        issued_at=ISSUED_AT,
        last_used_at=ISSUED_AT + timedelta(minutes=3),
    )
    await store_sessions(uow, session)

    stored = await _stored_session(uow, session)

    assert stored is not None
    assert stored.token_hash == session.token_hash
    assert stored.user_id == user.id
    assert stored.issued_at == session.issued_at
    assert stored.last_used_at == session.last_used_at
    assert stored.issued_at.utcoffset() is not None
    assert stored.last_used_at.utcoffset() is not None


async def test_an_unknown_session_is_not_found(
    uow: SqlAlchemyUnitOfWork, user: User
) -> None:
    unknown = SessionFactory.build(user_id=user.id)

    assert await _stored_session(uow, unknown) is None


async def test_a_recorded_use_is_stored_as_the_last_use_time(
    uow: SqlAlchemyUnitOfWork, user: User
) -> None:
    session = SessionFactory.build(user_id=user.id)
    await store_sessions(uow, session)
    session.record_use(ISSUED_AT + timedelta(minutes=5))

    async with uow:
        await uow.sessions.record_use(session)
        await uow.commit()

    stored = await _stored_session(uow, session)
    assert stored is not None
    assert stored.last_used_at == ISSUED_AT + timedelta(minutes=5)
    assert stored.issued_at == ISSUED_AT


async def test_a_recorded_use_leaves_the_other_sessions_unchanged(
    uow: SqlAlchemyUnitOfWork, user: User, other_user: User
) -> None:
    used = SessionFactory.build(user_id=user.id)
    same_user = SessionFactory.build(user_id=user.id)
    another_user = SessionFactory.build(user_id=other_user.id)
    await store_sessions(uow, used, same_user, another_user)
    used.record_use(ISSUED_AT + timedelta(minutes=5))

    async with uow:
        await uow.sessions.record_use(used)
        await uow.commit()

    for unused in (same_user, another_user):
        stored = await _stored_session(uow, unused)
        assert stored is not None
        assert stored.last_used_at == ISSUED_AT


async def test_an_older_use_never_moves_the_last_use_time_backwards(
    uow: SqlAlchemyUnitOfWork, user: User
) -> None:
    """A slower request carrying an older time cannot undo a later recorded use."""
    session = SessionFactory.build(user_id=user.id)
    await store_sessions(uow, session)
    latest = SessionFactory.build(
        user_id=user.id,
        token_hash=session.token_hash,
        last_used_at=ISSUED_AT + timedelta(minutes=9),
    )
    older = SessionFactory.build(
        user_id=user.id,
        token_hash=session.token_hash,
        last_used_at=ISSUED_AT + timedelta(minutes=4),
    )
    async with uow:
        await uow.sessions.record_use(latest)
        await uow.sessions.record_use(older)
        await uow.commit()

    stored = await _stored_session(uow, session)

    assert stored is not None
    assert stored.last_used_at == ISSUED_AT + timedelta(minutes=9)


async def test_a_use_of_a_session_that_is_not_stored_is_ignored(
    uow: SqlAlchemyUnitOfWork, user: User
) -> None:
    """A session revoked while its request was in flight does not fail the request."""
    session = SessionFactory.build(user_id=user.id)
    session.record_use(ISSUED_AT + timedelta(minutes=1))

    async with uow:
        await uow.sessions.record_use(session)
        await uow.commit()

    assert await _stored_session(uow, session) is None


async def test_deleting_a_session_removes_only_that_one(
    uow: SqlAlchemyUnitOfWork, user: User
) -> None:
    revoked = SessionFactory.build(user_id=user.id)
    kept = SessionFactory.build(user_id=user.id)
    await store_sessions(uow, revoked, kept)

    async with uow:
        await uow.sessions.delete(revoked.token_hash)
        await uow.commit()

    assert await _stored_session(uow, revoked) is None
    assert await _stored_session(uow, kept) is not None


async def test_deleting_an_unknown_session_is_not_an_error(
    uow: SqlAlchemyUnitOfWork, user: User
) -> None:
    """Logging out twice is harmless."""
    unknown = SessionFactory.build(user_id=user.id)

    async with uow:
        await uow.sessions.delete(unknown.token_hash)
        await uow.commit()


async def test_a_conditional_deletion_removes_only_the_given_session(
    uow: SqlAlchemyUnitOfWork, user: User
) -> None:
    deleted = SessionFactory.build(user_id=user.id)
    kept = SessionFactory.build(user_id=user.id)
    await store_sessions(uow, deleted, kept)
    async with uow:
        loaded = await uow.sessions.find_by_token_hash(deleted.token_hash)
    assert loaded is not None

    async with uow:
        await uow.sessions.delete_if_unchanged(loaded)
        await uow.commit()

    assert await _stored_session(uow, deleted) is None
    assert await _stored_session(uow, kept) is not None


async def test_a_conditional_deletion_keeps_a_session_used_since_it_was_loaded(
    uow: SqlAlchemyUnitOfWork, user: User
) -> None:
    """A use recorded after the load means the caller decided on stale data."""
    session = SessionFactory.build(user_id=user.id)
    await store_sessions(uow, session)
    async with uow:
        loaded = await uow.sessions.find_by_token_hash(session.token_hash)
    assert loaded is not None
    used = SessionFactory.build(
        user_id=user.id,
        token_hash=session.token_hash,
        last_used_at=ISSUED_AT + timedelta(minutes=5),
    )
    async with uow:
        await uow.sessions.record_use(used)
        await uow.commit()

    async with uow:
        await uow.sessions.delete_if_unchanged(loaded)
        await uow.commit()

    stored = await _stored_session(uow, session)
    assert stored is not None
    assert stored.last_used_at == used.last_used_at


async def test_a_conditional_deletion_of_an_unknown_session_is_not_an_error(
    uow: SqlAlchemyUnitOfWork, user: User
) -> None:
    """A session already gone, for instance revoked meanwhile, is simply left gone."""
    unknown = SessionFactory.build(user_id=user.id)

    async with uow:
        await uow.sessions.delete_if_unchanged(unknown)
        await uow.commit()

    assert await _stored_session(uow, unknown) is None


async def test_deleting_every_session_of_a_user_keeps_those_of_other_users(
    uow: SqlAlchemyUnitOfWork, user: User, other_user: User
) -> None:
    """Credential rotation revokes every session of that user, and only theirs."""
    first = SessionFactory.build(user_id=user.id)
    second = SessionFactory.build(user_id=user.id)
    others = SessionFactory.build(user_id=other_user.id)
    await store_sessions(uow, first, second, others)

    async with uow:
        await uow.sessions.delete_all_of_user(user.id)
        await uow.commit()

    assert await _stored_session(uow, first) is None
    assert await _stored_session(uow, second) is None
    assert await _stored_session(uow, others) is not None


async def test_deleting_every_session_of_a_user_without_sessions_is_not_an_error(
    uow: SqlAlchemyUnitOfWork, user: User
) -> None:
    async with uow:
        await uow.sessions.delete_all_of_user(user.id)
        await uow.commit()


async def test_every_session_of_a_user_is_found_expired_ones_too(
    uow: SqlAlchemyUnitOfWork, user: User
) -> None:
    """Deciding what is expired is up to the caller, not to the repository."""
    now = ISSUED_AT + SESSION_ABSOLUTE_LIFETIME
    valid = SessionFactory.build(user_id=user.id, issued_at=now, last_used_at=now)
    expired = SessionFactory.build(
        user_id=user.id, issued_at=ISSUED_AT, last_used_at=ISSUED_AT
    )
    assert expired.is_expired(now)
    await store_sessions(uow, valid, expired)

    async with uow:
        found = await uow.sessions.find_all_of_user(user.id)

    assert {session.token_hash for session in found} == {
        valid.token_hash,
        expired.token_hash,
    }


async def test_the_sessions_of_other_users_are_not_among_those_of_a_user(
    uow: SqlAlchemyUnitOfWork, user: User, other_user: User
) -> None:
    own = SessionFactory.build(user_id=user.id)
    others = SessionFactory.build(user_id=other_user.id)
    await store_sessions(uow, own, others)

    async with uow:
        found = await uow.sessions.find_all_of_user(user.id)

    assert [session.token_hash for session in found] == [own.token_hash]


async def test_a_user_without_sessions_has_an_empty_list_of_them(
    uow: SqlAlchemyUnitOfWork, user: User
) -> None:
    async with uow:
        found = await uow.sessions.find_all_of_user(user.id)

    assert found == []


async def test_deleting_a_user_deletes_their_sessions(
    uow: SqlAlchemyUnitOfWork,
    session_factory: async_sessionmaker[AsyncSession],
    user: User,
) -> None:
    session = SessionFactory.build(user_id=user.id)
    await store_sessions(uow, session)

    async with session_factory() as db_session:
        await db_session.execute(
            text("DELETE FROM users WHERE id = :id"), {"id": user.id.value}
        )
        await db_session.commit()

    assert await _stored_session(uow, session) is None


async def test_session_changes_are_discarded_on_a_normal_exit_without_commit(
    uow: SqlAlchemyUnitOfWork, user: User
) -> None:
    kept = SessionFactory.build(user_id=user.id)
    await store_sessions(uow, kept)
    uncommitted = SessionFactory.build(user_id=user.id)

    async with uow:
        await uow.sessions.add(uncommitted)
        await uow.sessions.delete(kept.token_hash)

    assert await _stored_session(uow, uncommitted) is None
    assert await _stored_session(uow, kept) is not None


@pytest.mark.parametrize(
    "find_session", _SESSION_FINDERS.values(), ids=_SESSION_FINDERS.keys()
)
async def test_every_finder_reports_a_corrupted_session_next_to_a_valid_one(
    uow: SqlAlchemyUnitOfWork,
    corrupt_stored_sessions: Callable[[], Awaitable[None]],
    user: User,
    find_session: _FindSession,
) -> None:
    corrupted = SessionFactory.build(user_id=user.id)
    await store_sessions(uow, corrupted)
    await corrupt_stored_sessions()
    # Stored afterwards, because the corruption touches every stored session.
    await store_sessions(uow, SessionFactory.build(user_id=user.id))

    with pytest.raises(CorruptedRecordError) as error_info:
        async with uow:
            await find_session(uow, corrupted)

    assert isinstance(error_info.value.__cause__, DomainValidationError)
    # Compared as a whole, so that no stored value can be added to it.
    assert (
        str(error_info.value)
        == f"Persisted Session 'of user {user.id.value}' violates domain rules."
    )


# Each value is one that a lenient read could repair. A malformed token hash cannot be
# searched for, so the record is reached through its user.
@pytest.mark.parametrize(
    ("corruption", "bad_value"),
    [
        pytest.param(
            "UPDATE sessions SET token_hash = :bad_value RETURNING token_hash",
            NEWLINE_IN_PLACE_OF_PADDING,
            id="token-hash-with-a-newline",
        ),
        pytest.param(
            "UPDATE sessions SET last_used_at = :bad_value RETURNING last_used_at",
            ISSUED_AT - timedelta(seconds=1),
            id="last-use-before-the-issue",
        ),
    ],
)
async def test_a_corrupted_column_of_a_session_is_reported_and_never_repaired(
    uow: SqlAlchemyUnitOfWork,
    session_factory: async_sessionmaker[AsyncSession],
    user: User,
    corruption: str,
    bad_value: str | datetime,
) -> None:
    await store_sessions(uow, SessionFactory.build(user_id=user.id))
    async with session_factory() as db_session:
        # Only the last use needs it: the constraint keeps out one before the issue. It
        # is back once the transaction of the test is rolled back.
        await db_session.execute(
            text(
                "ALTER TABLE sessions DROP CONSTRAINT ck_sessions_last_use_after_issue"
            )
        )
        result = await db_session.execute(text(corruption), {"bad_value": bad_value})
        stored_value = result.scalar_one()
        await db_session.commit()
    # A value the database had already changed would not test how it is read.
    assert stored_value == bad_value

    with pytest.raises(CorruptedRecordError) as error_info:
        async with uow:
            await uow.sessions.find_all_of_user(user.id)

    assert isinstance(error_info.value.__cause__, DomainValidationError)
    assert (
        str(error_info.value)
        == f"Persisted Session 'of user {user.id.value}' violates domain rules."
    )


def test_the_session_repository_is_not_reachable_before_entry(
    uow: SqlAlchemyUnitOfWork,
) -> None:
    with pytest.raises(UnitOfWorkNotEnteredError):
        _ = uow.sessions


async def test_the_session_repository_is_not_reachable_after_exit(
    uow: SqlAlchemyUnitOfWork,
) -> None:
    async with uow:
        pass

    with pytest.raises(UnitOfWorkNotEnteredError):
        _ = uow.sessions
