import uuid

import pytest

from babylon.auth.application.authenticate_session import AuthenticatedSessionDTO
from babylon.auth.application.revoke_session import RevokeSession
from babylon.auth.domain.entities import Session
from babylon.auth.domain.value_objects import UserId

from .conftest import StoreSession
from .fakes import FakeUnitOfWork


def _authenticated(session: Session) -> AuthenticatedSessionDTO:
    return AuthenticatedSessionDTO(
        user_id=session.user_id.value, session_token_hash=session.token_hash.value
    )


@pytest.fixture
def use_case(uow: FakeUnitOfWork) -> RevokeSession:
    return RevokeSession(uow)


class TestRevokeSession:
    async def test_the_given_session_is_deleted(
        self, use_case: RevokeSession, uow: FakeUnitOfWork, store_session: StoreSession
    ) -> None:
        _, session = await store_session()

        await use_case(_authenticated(session))

        assert await uow.sessions.find_by_token_hash(session.token_hash) is None

    async def test_the_other_sessions_of_the_same_user_are_kept(
        self, use_case: RevokeSession, uow: FakeUnitOfWork, store_session: StoreSession
    ) -> None:
        user_id = UserId(uuid.uuid7())
        _, revoked = await store_session(user_id=user_id)
        _, kept = await store_session(user_id=user_id)

        await use_case(_authenticated(revoked))

        assert await uow.sessions.find_by_token_hash(kept.token_hash) is not None

    async def test_the_revocation_is_committed(
        self, use_case: RevokeSession, uow: FakeUnitOfWork, store_session: StoreSession
    ) -> None:
        _, session = await store_session()

        await use_case(_authenticated(session))

        assert uow.committed

    async def test_revoking_a_session_that_is_already_gone_succeeds(
        self, use_case: RevokeSession, store_session: StoreSession
    ) -> None:
        _, session = await store_session()
        await use_case(_authenticated(session))

        await use_case(_authenticated(session))
