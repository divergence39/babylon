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
    Session,
)
from babylon.auth.domain.exceptions import InvalidSessionError
from babylon.auth.domain.value_objects import SessionToken, UserId

from .fakes import FakeClock, FakeSessionTokenService, FakeUnitOfWork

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


_LAST_USES_BEFORE_A_REQUEST = pytest.mark.parametrize(
    "last_used_ago",
    [
        timedelta(0),
        timedelta(seconds=59),
        timedelta(minutes=1),
        timedelta(minutes=14, seconds=59),
    ],
    ids=["just-used", "under-a-minute", "a-minute", "almost-idle"],
)


class TestIdleTimeoutExtension:
    """Specification section 5.3, Lifetime: valid 14 to 15 minutes after a request."""

    @_LAST_USES_BEFORE_A_REQUEST
    async def test_a_request_keeps_the_session_valid_for_14_minutes(
        self, use_case, clock, seed_session, last_used_ago
    ):
        token, _ = await seed_session(last_used_ago=last_used_ago)
        await use_case(AuthenticateSessionQueryDTO(token.value))

        clock.advance(timedelta(minutes=14))

        await use_case(AuthenticateSessionQueryDTO(token.value))

    @_LAST_USES_BEFORE_A_REQUEST
    async def test_a_session_expires_15_minutes_after_the_last_request(
        self, use_case, clock, seed_session, last_used_ago
    ):
        token, _ = await seed_session(last_used_ago=last_used_ago)
        await use_case(AuthenticateSessionQueryDTO(token.value))

        clock.advance(SESSION_IDLE_TIMEOUT)

        with pytest.raises(InvalidSessionError):
            await use_case(AuthenticateSessionQueryDTO(token.value))
