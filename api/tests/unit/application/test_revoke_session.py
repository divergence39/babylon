import uuid

import pytest

from babylon.auth.application.authenticate_session import AuthenticatedSessionDTO
from babylon.auth.application.revoke_session import RevokeSession
from babylon.auth.domain.entities import Session
from babylon.auth.domain.value_objects import SessionTokenHash, UserId

from .fakes import FakeClock, FakeSessionTokenService, FakeUnitOfWork


def _authenticated(token_hash: str) -> AuthenticatedSessionDTO:
    return AuthenticatedSessionDTO(user_id=uuid.uuid7(), session_token_hash=token_hash)


@pytest.fixture
def use_case(uow: FakeUnitOfWork) -> RevokeSession:
    return RevokeSession(uow)


async def _store_session(
    uow: FakeUnitOfWork,
    session_token_service: FakeSessionTokenService,
    clock: FakeClock,
    user_id: UserId,
) -> SessionTokenHash:
    token_hash = session_token_service.hash_token(
        session_token_service.generate_token()
    )
    await uow.sessions.add(
        Session(
            token_hash=token_hash,
            user_id=user_id,
            issued_at=clock.now(),
            last_used_at=clock.now(),
        )
    )
    return token_hash


class TestRevokeSession:
    async def test_the_given_session_is_deleted(
        self, use_case, uow, session_token_service, clock
    ):
        token_hash = await _store_session(
            uow, session_token_service, clock, UserId(uuid.uuid7())
        )

        await use_case(_authenticated(token_hash.value))

        assert await uow.sessions.find_by_token_hash(token_hash) is None

    async def test_the_other_sessions_of_the_same_user_are_kept(
        self, use_case, uow, session_token_service, clock
    ):
        user_id = UserId(uuid.uuid7())
        revoked = await _store_session(uow, session_token_service, clock, user_id)
        kept = await _store_session(uow, session_token_service, clock, user_id)

        await use_case(_authenticated(revoked.value))

        assert await uow.sessions.find_by_token_hash(kept) is not None

    async def test_the_sessions_of_other_users_are_kept(
        self, use_case, uow, session_token_service, clock
    ):
        revoked = await _store_session(
            uow, session_token_service, clock, UserId(uuid.uuid7())
        )
        kept = await _store_session(
            uow, session_token_service, clock, UserId(uuid.uuid7())
        )

        await use_case(_authenticated(revoked.value))

        assert await uow.sessions.find_by_token_hash(kept) is not None

    async def test_the_revocation_is_committed(
        self, use_case, uow, session_token_service, clock
    ):
        token_hash = await _store_session(
            uow, session_token_service, clock, UserId(uuid.uuid7())
        )

        await use_case(_authenticated(token_hash.value))

        assert uow.committed
        assert not uow.rolled_back

    async def test_revoking_a_session_that_is_already_gone_succeeds(
        self, use_case, uow, session_token_service
    ):
        gone = session_token_service.hash_token(session_token_service.generate_token())

        await use_case(_authenticated(gone.value))

        assert uow.committed
