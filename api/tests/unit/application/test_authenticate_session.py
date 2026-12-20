import traceback
import uuid
from collections.abc import Awaitable, Callable
from datetime import timedelta

import pytest

from babylon.auth.application.authenticate_session import (
    AuthenticatedSessionDTO,
    AuthenticateSession,
    AuthenticateSessionQueryDTO,
)
from babylon.auth.domain.entities import (
    SESSION_IDLE_TIMEOUT,
    SESSION_USE_RECORDING_INTERVAL,
    Session,
)
from babylon.auth.domain.exceptions import InvalidSessionError
from babylon.auth.domain.value_objects import SessionToken, UserId

from .fakes import FakeClock, FakeSessionTokenService, FakeUnitOfWork

_ONE_SECOND = timedelta(seconds=1)
_REJECTED_VALUE = "rejected-0xDEADBEEF"


@pytest.fixture
def use_case(uow, session_token_service, clock):
    return AuthenticateSession(uow, session_token_service, clock)


@pytest.fixture
def seed_session(
    uow: FakeUnitOfWork,
    session_token_service: FakeSessionTokenService,
    clock: FakeClock,
) -> Callable[..., Awaitable[tuple[SessionToken, Session]]]:
    """Store a session issued and last used the given time ago; return its token."""

    async def _seed(
        *,
        issued_ago: timedelta | None = None,
        last_used_ago: timedelta = timedelta(0),
        user_id: UserId | None = None,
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
        return token, session

    return _seed


class TestAuthenticateSession:
    async def test_a_valid_session_yields_its_user_and_its_token_hash(
        self, use_case, seed_session
    ):
        token, session = await seed_session()

        authenticated = await use_case(AuthenticateSessionQueryDTO(token.value))

        assert isinstance(authenticated, AuthenticatedSessionDTO)
        assert authenticated.user_id == session.user_id.value
        assert authenticated.session_token_hash == session.token_hash.value

    async def test_an_unknown_token_is_rejected(
        self, use_case, uow, session_token_service
    ):
        unknown = session_token_service.generate_token()

        with pytest.raises(InvalidSessionError):
            await use_case(AuthenticateSessionQueryDTO(unknown.value))

        assert not uow.committed

    async def test_a_missing_token_is_rejected(self, use_case):
        with pytest.raises(InvalidSessionError):
            await use_case(AuthenticateSessionQueryDTO(None))

    async def test_a_malformed_token_is_rejected_as_an_invalid_session(self, use_case):
        # A uniform 401: a validation error would let a caller tell a malformed
        # token from an unknown one (specification section 5.3, Rejection).
        with pytest.raises(InvalidSessionError):
            await use_case(AuthenticateSessionQueryDTO("not-base64"))

    @pytest.mark.parametrize("rejection", ["malformed", "expired"])
    async def test_a_rejection_leaves_no_token_in_the_exception_chain(
        self, use_case, seed_session, rejection
    ):
        token, session = await seed_session(last_used_ago=SESSION_IDLE_TIMEOUT)
        presented = {"malformed": _REJECTED_VALUE, "expired": token.value}[rejection]

        with pytest.raises(InvalidSessionError) as raised:
            await use_case(AuthenticateSessionQueryDTO(presented))

        # The traceback is what a log record carries.
        rendered = "".join(traceback.format_exception(raised.value))
        for secret in (presented, session.token_hash.value):
            assert secret not in rendered

    async def test_a_session_idle_for_the_timeout_is_rejected(
        self, use_case, seed_session
    ):
        token, _ = await seed_session(last_used_ago=SESSION_IDLE_TIMEOUT)

        with pytest.raises(InvalidSessionError):
            await use_case(AuthenticateSessionQueryDTO(token.value))

    async def test_an_expired_session_is_not_refreshed(
        self, use_case, uow, seed_session
    ):
        token, session = await seed_session(last_used_ago=SESSION_IDLE_TIMEOUT)

        with pytest.raises(InvalidSessionError):
            await use_case(AuthenticateSessionQueryDTO(token.value))

        stored = await uow.sessions.find_by_token_hash(session.token_hash)
        assert stored.last_used_at == session.last_used_at
        assert not uow.committed


class TestUseRecording:
    async def test_a_use_is_recorded_once_the_interval_has_passed(
        self, use_case, uow, clock, seed_session
    ):
        token, session = await seed_session(
            last_used_ago=SESSION_USE_RECORDING_INTERVAL
        )

        await use_case(AuthenticateSessionQueryDTO(token.value))

        stored = await uow.sessions.find_by_token_hash(session.token_hash)
        assert stored.last_used_at == clock.now()
        assert uow.committed

    async def test_a_use_within_the_interval_is_not_recorded(
        self, use_case, uow, seed_session
    ):
        token, session = await seed_session(
            last_used_ago=SESSION_USE_RECORDING_INTERVAL - _ONE_SECOND
        )

        await use_case(AuthenticateSessionQueryDTO(token.value))

        stored = await uow.sessions.find_by_token_hash(session.token_hash)
        assert stored.last_used_at == session.last_used_at
        assert not uow.committed
