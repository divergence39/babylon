"""Integration tests of session persistence through the Unit of Work."""

from collections.abc import Awaitable, Callable
from datetime import timedelta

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

from .factories import SessionFactory, UserFactory

ISSUED_AT = SessionFactory.DEFAULT_ISSUED_AT
OTHER_USER_ID = "018e6c4e-5e13-7fa3-aecd-8c4cc87ed166"
OTHER_USERNAME_INDEX = "T09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT08="


async def _store_user(uow: SqlAlchemyUnitOfWork, user: User) -> None:
    async with uow:
        await uow.users.add(user)
        await uow.commit()


async def _store_sessions(uow: SqlAlchemyUnitOfWork, *sessions: Session) -> None:
    async with uow:
        for session in sessions:
            await uow.sessions.add(session)
        await uow.commit()


async def _stored_session(
    uow: SqlAlchemyUnitOfWork, session: Session
) -> Session | None:
    async with uow:
        return await uow.sessions.find_by_token_hash(session.token_hash)


async def _is_stored(uow: SqlAlchemyUnitOfWork, session: Session) -> bool:
    return await _stored_session(uow, session) is not None


@pytest.fixture
async def user(uow: SqlAlchemyUnitOfWork) -> User:
    """Provide a stored user that sessions can belong to."""
    stored_user = UserFactory.build()
    await _store_user(uow, stored_user)
    return stored_user


@pytest.mark.asyncio
async def test_added_session_is_found_with_all_its_state(
    uow: SqlAlchemyUnitOfWork, user: User
) -> None:
    """A stored session comes back with its identity, owner and aware timestamps."""
    session = SessionFactory.build(
        user_id=user.id,
        issued_at=ISSUED_AT,
        last_used_at=ISSUED_AT + timedelta(minutes=3),
    )
    await _store_sessions(uow, session)

    stored = await _stored_session(uow, session)

    assert stored is not None
    assert stored.token_hash == session.token_hash
    assert stored.user_id == user.id
    assert stored.issued_at == session.issued_at
    assert stored.last_used_at == session.last_used_at
    assert stored.issued_at.utcoffset() is not None
    assert stored.last_used_at.utcoffset() is not None


@pytest.mark.asyncio
async def test_unknown_session_is_not_found(
    uow: SqlAlchemyUnitOfWork, user: User
) -> None:
    """Looking up a token hash that was never stored returns None."""
    unknown = SessionFactory.build(user_id=user.id)

    assert await _stored_session(uow, unknown) is None


@pytest.mark.asyncio
async def test_record_use_persists_the_new_last_use_time(
    uow: SqlAlchemyUnitOfWork, user: User
) -> None:
    """A recorded use survives a commit and postpones the idle timeout."""
    session = SessionFactory.build(user_id=user.id)
    await _store_sessions(uow, session)
    session.record_use(ISSUED_AT + timedelta(minutes=5))

    async with uow:
        await uow.sessions.record_use(session)
        await uow.commit()

    stored = await _stored_session(uow, session)
    assert stored is not None
    assert stored.last_used_at == ISSUED_AT + timedelta(minutes=5)
    assert stored.issued_at == ISSUED_AT


@pytest.mark.asyncio
async def test_record_use_never_moves_the_last_use_time_backwards(
    uow: SqlAlchemyUnitOfWork, user: User
) -> None:
    """A slower request carrying an older time cannot undo a later recorded use."""
    session = SessionFactory.build(user_id=user.id)
    await _store_sessions(uow, session)
    latest = Session(
        session.token_hash, user.id, ISSUED_AT, ISSUED_AT + timedelta(minutes=9)
    )
    older = Session(
        session.token_hash, user.id, ISSUED_AT, ISSUED_AT + timedelta(minutes=4)
    )
    async with uow:
        await uow.sessions.record_use(latest)
        await uow.sessions.record_use(older)
        await uow.commit()

    stored = await _stored_session(uow, session)

    assert stored is not None
    assert stored.last_used_at == ISSUED_AT + timedelta(minutes=9)


@pytest.mark.asyncio
async def test_record_use_of_a_deleted_session_is_ignored(
    uow: SqlAlchemyUnitOfWork, user: User
) -> None:
    """A session revoked while its request was in flight does not fail the request."""
    session = SessionFactory.build(user_id=user.id)
    session.record_use(ISSUED_AT + timedelta(minutes=1))

    async with uow:
        await uow.sessions.record_use(session)
        await uow.commit()

    assert await _stored_session(uow, session) is None


@pytest.mark.asyncio
async def test_delete_removes_only_the_given_session(
    uow: SqlAlchemyUnitOfWork, user: User
) -> None:
    """Revoking one session leaves the others of the same user untouched."""
    revoked = SessionFactory.build(user_id=user.id)
    kept = SessionFactory.build(user_id=user.id)
    await _store_sessions(uow, revoked, kept)

    async with uow:
        await uow.sessions.delete(revoked.token_hash)
        await uow.commit()

    assert await _stored_session(uow, revoked) is None
    assert await _stored_session(uow, kept) is not None


@pytest.mark.asyncio
async def test_delete_of_an_unknown_session_is_not_an_error(
    uow: SqlAlchemyUnitOfWork, user: User
) -> None:
    """Logging out twice is harmless."""
    unknown = SessionFactory.build(user_id=user.id)

    async with uow:
        await uow.sessions.delete(unknown.token_hash)
        await uow.commit()


@pytest.mark.asyncio
async def test_delete_if_unchanged_deletes_a_session_stored_as_given(
    uow: SqlAlchemyUnitOfWork, user: User
) -> None:
    """A session nobody used since it was loaded is deleted, and only that one."""
    deleted = SessionFactory.build(user_id=user.id)
    kept = SessionFactory.build(user_id=user.id)
    await _store_sessions(uow, deleted, kept)
    async with uow:
        loaded = await uow.sessions.find_by_token_hash(deleted.token_hash)
    assert loaded is not None

    async with uow:
        await uow.sessions.delete_if_unchanged(loaded)
        await uow.commit()

    assert await _stored_session(uow, deleted) is None
    assert await _stored_session(uow, kept) is not None


@pytest.mark.asyncio
async def test_delete_if_unchanged_keeps_a_session_used_since_it_was_loaded(
    uow: SqlAlchemyUnitOfWork, user: User
) -> None:
    """A use recorded after the load means the caller decided on stale data."""
    session = SessionFactory.build(user_id=user.id)
    await _store_sessions(uow, session)
    async with uow:
        loaded = await uow.sessions.find_by_token_hash(session.token_hash)
    assert loaded is not None
    used = Session(
        session.token_hash, user.id, ISSUED_AT, ISSUED_AT + timedelta(minutes=5)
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


@pytest.mark.asyncio
async def test_delete_if_unchanged_of_an_unknown_session_is_not_an_error(
    uow: SqlAlchemyUnitOfWork, user: User
) -> None:
    """A session already gone, for instance revoked meanwhile, is simply left gone."""
    unknown = SessionFactory.build(user_id=user.id)

    async with uow:
        await uow.sessions.delete_if_unchanged(unknown)
        await uow.commit()

    assert await _stored_session(uow, unknown) is None


@pytest.mark.asyncio
async def test_delete_all_of_user_keeps_the_sessions_of_other_users(
    uow: SqlAlchemyUnitOfWork, user: User
) -> None:
    """Credential rotation revokes every session of that user, and only theirs."""
    other_user = UserFactory.build(
        user_id=OTHER_USER_ID, username_index=OTHER_USERNAME_INDEX
    )
    await _store_user(uow, other_user)
    first = SessionFactory.build(user_id=user.id)
    second = SessionFactory.build(user_id=user.id)
    others = SessionFactory.build(user_id=other_user.id)
    await _store_sessions(uow, first, second, others)

    async with uow:
        await uow.sessions.delete_all_of_user(user.id)
        await uow.commit()

    assert await _stored_session(uow, first) is None
    assert await _stored_session(uow, second) is None
    assert await _stored_session(uow, others) is not None


@pytest.mark.asyncio
async def test_find_all_of_user_returns_every_session_of_the_user_expired_ones_too(
    uow: SqlAlchemyUnitOfWork, user: User
) -> None:
    """Deciding what is expired is up to the caller, not to the repository."""
    now = ISSUED_AT + SESSION_ABSOLUTE_LIFETIME
    valid = SessionFactory.build(user_id=user.id, issued_at=now, last_used_at=now)
    expired = SessionFactory.build(
        user_id=user.id, issued_at=ISSUED_AT, last_used_at=ISSUED_AT
    )
    assert expired.is_expired(now)
    await _store_sessions(uow, valid, expired)

    async with uow:
        found = await uow.sessions.find_all_of_user(user.id)

    assert {session.token_hash for session in found} == {
        valid.token_hash,
        expired.token_hash,
    }


@pytest.mark.asyncio
async def test_find_all_of_user_returns_sessions_as_stored(
    uow: SqlAlchemyUnitOfWork, user: User
) -> None:
    stored = SessionFactory.build(
        user_id=user.id,
        issued_at=ISSUED_AT,
        last_used_at=ISSUED_AT + timedelta(minutes=5),
    )
    await _store_sessions(uow, stored)

    async with uow:
        (found,) = await uow.sessions.find_all_of_user(user.id)

    assert found == stored
    assert found.user_id == user.id
    assert found.issued_at == stored.issued_at
    assert found.last_used_at == stored.last_used_at


@pytest.mark.asyncio
async def test_find_all_of_user_does_not_return_the_sessions_of_other_users(
    uow: SqlAlchemyUnitOfWork, user: User
) -> None:
    other_user = UserFactory.build(
        user_id=OTHER_USER_ID, username_index=OTHER_USERNAME_INDEX
    )
    await _store_user(uow, other_user)
    own = SessionFactory.build(user_id=user.id)
    others = SessionFactory.build(user_id=other_user.id)
    await _store_sessions(uow, own, others)

    async with uow:
        found = await uow.sessions.find_all_of_user(user.id)

    assert [session.token_hash for session in found] == [own.token_hash]


@pytest.mark.asyncio
async def test_find_all_of_user_returns_an_empty_list_for_a_user_without_sessions(
    uow: SqlAlchemyUnitOfWork, user: User
) -> None:
    async with uow:
        found = await uow.sessions.find_all_of_user(user.id)

    assert found == []


@pytest.mark.asyncio
async def test_deleting_a_user_deletes_their_sessions(
    uow: SqlAlchemyUnitOfWork,
    session_factory: async_sessionmaker[AsyncSession],
    user: User,
) -> None:
    """The database cascades the removal of a user to their sessions."""
    session = SessionFactory.build(user_id=user.id)
    await _store_sessions(uow, session)

    async with session_factory() as db_session:
        await db_session.execute(
            text("DELETE FROM users WHERE id = :id"), {"id": user.id.value}
        )
        await db_session.commit()

    assert await _stored_session(uow, session) is None


@pytest.mark.asyncio
async def test_changes_without_commit_are_rolled_back(
    uow: SqlAlchemyUnitOfWork, user: User
) -> None:
    """Sessions added or deleted in a unit of work that never commits are not kept."""
    kept = SessionFactory.build(user_id=user.id)
    await _store_sessions(uow, kept)
    uncommitted = SessionFactory.build(user_id=user.id)

    async with uow:
        await uow.sessions.add(uncommitted)
        await uow.sessions.delete(kept.token_hash)

    assert await _stored_session(uow, uncommitted) is None
    assert await _stored_session(uow, kept) is not None


@pytest.mark.asyncio
async def test_find_reports_a_row_breaking_domain_rules_as_corrupted(
    uow: SqlAlchemyUnitOfWork,
    corrupt_stored_sessions: Callable[[], Awaitable[None]],
    user: User,
) -> None:
    """A stored row the domain rejects is reported without leaking the token hash."""
    session = SessionFactory.build(user_id=user.id)
    await _store_sessions(uow, session)
    await corrupt_stored_sessions()

    with pytest.raises(CorruptedRecordError) as error_info:
        async with uow:
            await uow.sessions.find_by_token_hash(session.token_hash)

    assert isinstance(error_info.value.__cause__, DomainValidationError)
    assert session.token_hash.value not in str(error_info.value)


def test_sessions_are_not_reachable_outside_the_unit_of_work(
    uow: SqlAlchemyUnitOfWork,
) -> None:
    """Using the repository before entering the unit of work is a programming error."""
    with pytest.raises(UnitOfWorkNotEnteredError):
        _ = uow.sessions
