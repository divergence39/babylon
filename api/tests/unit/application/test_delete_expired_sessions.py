import uuid
from datetime import timedelta

import pytest

from babylon.auth.application.delete_expired_sessions import DeleteExpiredSessions
from babylon.auth.domain.entities import (
    SESSION_ABSOLUTE_LIFETIME,
    SESSION_IDLE_TIMEOUT,
    Session,
)
from babylon.auth.domain.ports import IUnitOfWork
from babylon.auth.domain.value_objects import SessionTokenHash, UserId


@pytest.fixture
def use_case(uow, clock):
    return DeleteExpiredSessions(uow, clock)


@pytest.fixture
def build_session(clock, session_token_service):
    """Build a session issued and last used the given time ago."""

    def _build(*, issued_ago: timedelta, last_used_ago: timedelta) -> Session:
        token = session_token_service.generate_token()
        return Session(
            token_hash=session_token_service.hash_token(token),
            user_id=UserId(uuid.uuid7()),
            issued_at=clock.now() - issued_ago,
            last_used_at=clock.now() - last_used_ago,
        )

    return _build


async def _is_stored(uow: IUnitOfWork, token_hash: SessionTokenHash) -> bool:
    return await uow.sessions.find_by_token_hash(token_hash) is not None


class TestDeleteExpiredSessions:
    async def test_a_session_idle_for_too_long_is_deleted(
        self, use_case, uow, build_session
    ):
        idle = build_session(
            issued_ago=SESSION_IDLE_TIMEOUT + timedelta(minutes=5),
            last_used_ago=SESSION_IDLE_TIMEOUT,
        )
        await uow.sessions.add(idle)

        await use_case()

        assert not await _is_stored(uow, idle.token_hash)

    async def test_a_session_past_its_absolute_lifetime_is_deleted_even_if_in_use(
        self, use_case, uow, build_session
    ):
        too_old = build_session(
            issued_ago=SESSION_ABSOLUTE_LIFETIME, last_used_ago=timedelta(seconds=1)
        )
        await uow.sessions.add(too_old)

        await use_case()

        assert not await _is_stored(uow, too_old.token_hash)

    async def test_a_valid_session_is_kept(self, use_case, uow, build_session):
        valid = build_session(
            issued_ago=timedelta(minutes=10), last_used_ago=timedelta(minutes=1)
        )
        await uow.sessions.add(valid)

        await use_case()

        assert await _is_stored(uow, valid.token_hash)

    async def test_the_cleanup_is_committed(self, use_case, uow):
        await use_case()

        assert uow.committed
