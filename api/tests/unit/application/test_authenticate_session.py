import traceback
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta

import pytest

from babylon.auth.application.authenticate_session import (
    AuthenticatedSessionDTO,
    AuthenticateSession,
    AuthenticateSessionQueryDTO,
)
from babylon.auth.domain.entities import (
    SESSION_ABSOLUTE_LIFETIME,
    SESSION_IDLE_TIMEOUT,
    SESSION_USE_RECORDING_INTERVAL,
    Session,
)
from babylon.auth.domain.exceptions import InvalidSessionError
from babylon.auth.domain.value_objects import SessionToken, UserId
from babylon.shared.domain.exceptions import DomainValidationError

from .fakes import FakeClock, FakeSessionTokenService, FakeUnitOfWork

_ONE_SECOND = timedelta(seconds=1)
_REJECTED_VALUE = "rejected-0xDEADBEEF"


class _TickingClock(FakeClock):
    """Clock that moves one second forward after every read."""

    def now(self) -> datetime:
        instant = super().now()
        self.advance(_ONE_SECOND)
        return instant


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
        # Only the use case under test may be observed hashing tokens.
        session_token_service.hashed.clear()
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

    async def test_a_missing_token_is_rejected_without_touching_the_store(
        self, use_case, uow, session_token_service
    ):
        with pytest.raises(InvalidSessionError):
            await use_case(AuthenticateSessionQueryDTO(None))

        assert session_token_service.hashed == []
        assert not uow.committed
        assert not uow.rolled_back

    @pytest.mark.parametrize(
        "malformed_token",
        [
            "",
            "not-base64",
            "A" * 43,  # one character short
            "A" * 45,  # one character too long
            "A" * 42 + "B=",  # last character with unused bits set: not canonical
            "A" * 43 + "=\n",  # trailing newline
            " " + "A" * 42 + "A=",  # leading whitespace
            "A" * 42 + "A==",  # extra padding
            "\u0660" * 42 + "A=",  # Unicode digits
        ],
    )
    async def test_a_malformed_token_is_rejected_as_an_invalid_session(
        self, use_case, uow, session_token_service, malformed_token
    ):
        # A uniform 401: a validation error would let a caller tell a malformed
        # token from an unknown one (specification section 5.3, Rejection).
        with pytest.raises(InvalidSessionError) as raised:
            await use_case(AuthenticateSessionQueryDTO(malformed_token))

        assert not isinstance(raised.value, DomainValidationError)
        assert session_token_service.hashed == []
        assert not uow.committed

    async def test_a_malformed_token_leaves_no_trace_of_the_validation_failure(
        self, use_case
    ):
        with pytest.raises(InvalidSessionError) as raised:
            await use_case(AuthenticateSessionQueryDTO(_REJECTED_VALUE))

        # The traceback is what a log record carries: it must not reveal what a
        # valid token looks like, nor echo the rejected value.
        rendered = "".join(traceback.format_exception(raised.value))
        assert "SessionToken" not in rendered
        assert _REJECTED_VALUE not in rendered

    async def test_the_error_carries_nothing_about_the_token(
        self, use_case, seed_session
    ):
        token, session = await seed_session(last_used_ago=SESSION_IDLE_TIMEOUT)

        with pytest.raises(InvalidSessionError) as raised:
            await use_case(AuthenticateSessionQueryDTO(token.value))

        carried = [str(raised.value), repr(raised.value), *map(str, raised.value.args)]
        for value in (token.value, session.token_hash.value, str(session.user_id)):
            assert all(value not in text for text in carried)
        assert raised.value.__cause__ is None

    async def test_a_session_idle_for_the_timeout_is_rejected(
        self, use_case, seed_session
    ):
        token, _ = await seed_session(last_used_ago=SESSION_IDLE_TIMEOUT)

        with pytest.raises(InvalidSessionError):
            await use_case(AuthenticateSessionQueryDTO(token.value))

    async def test_a_session_idle_for_just_under_the_timeout_is_accepted(
        self, use_case, seed_session
    ):
        token, _ = await seed_session(last_used_ago=SESSION_IDLE_TIMEOUT - _ONE_SECOND)

        await use_case(AuthenticateSessionQueryDTO(token.value))

    async def test_a_session_at_its_absolute_lifetime_is_rejected_even_if_just_used(
        self, use_case, seed_session
    ):
        token, _ = await seed_session(
            issued_ago=SESSION_ABSOLUTE_LIFETIME, last_used_ago=_ONE_SECOND
        )

        with pytest.raises(InvalidSessionError):
            await use_case(AuthenticateSessionQueryDTO(token.value))

    async def test_a_session_just_under_its_absolute_lifetime_is_accepted(
        self, use_case, seed_session
    ):
        token, _ = await seed_session(
            issued_ago=SESSION_ABSOLUTE_LIFETIME - _ONE_SECOND,
            last_used_ago=_ONE_SECOND,
        )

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

    async def test_recording_a_use_does_not_change_the_issue_time(
        self, use_case, uow, seed_session
    ):
        token, session = await seed_session(
            last_used_ago=SESSION_USE_RECORDING_INTERVAL
        )

        await use_case(AuthenticateSessionQueryDTO(token.value))

        stored = await uow.sessions.find_by_token_hash(session.token_hash)
        assert stored.issued_at == session.issued_at

    async def test_expiry_and_use_recording_judge_the_same_instant(
        self, uow, session_token_service
    ):
        first_instant = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
        ticking_clock = _TickingClock(first_instant)
        token = session_token_service.generate_token()
        session = Session(
            token_hash=session_token_service.hash_token(token),
            user_id=UserId(uuid.uuid7()),
            issued_at=first_instant - timedelta(minutes=5),
            last_used_at=first_instant - SESSION_USE_RECORDING_INTERVAL,
        )
        await uow.sessions.add(session)
        use_case = AuthenticateSession(uow, session_token_service, ticking_clock)

        await use_case(AuthenticateSessionQueryDTO(token.value))

        stored = await uow.sessions.find_by_token_hash(session.token_hash)
        assert stored.last_used_at == first_instant
