import traceback
from datetime import timedelta

import pytest

from babylon.auth.application.authenticate_session import (
    AuthenticateSession,
    AuthenticateSessionQueryDTO,
)
from babylon.auth.domain.entities import (
    SESSION_ABSOLUTE_LIFETIME,
    SESSION_IDLE_TIMEOUT,
    SESSION_USE_RECORDING_INTERVAL,
)
from babylon.auth.domain.exceptions import InvalidSessionError
from tests.fake_clock import FakeClock

from .conftest import StoreSession
from .fakes import FakeSessionTokenService, FakeUnitOfWork

_REJECTED_VALUE = "rejected-0xDEADBEEF"


@pytest.fixture
def use_case(
    uow: FakeUnitOfWork,
    session_token_service: FakeSessionTokenService,
    clock: FakeClock,
) -> AuthenticateSession:
    return AuthenticateSession(uow, session_token_service, clock)


class TestAuthenticateSession:
    async def test_a_valid_session_yields_its_user_and_its_token_hash(
        self, use_case: AuthenticateSession, store_session: StoreSession
    ) -> None:
        token, session = await store_session()

        authenticated = await use_case(AuthenticateSessionQueryDTO(token.value))

        assert authenticated.user_id == session.user_id.value
        assert authenticated.session_token_hash == session.token_hash.value

    async def test_an_unknown_token_is_rejected(
        self,
        use_case: AuthenticateSession,
        uow: FakeUnitOfWork,
        session_token_service: FakeSessionTokenService,
    ) -> None:
        unknown = session_token_service.generate_token()

        with pytest.raises(InvalidSessionError):
            await use_case(AuthenticateSessionQueryDTO(unknown.value))

        assert not uow.committed

    async def test_a_missing_token_is_rejected(
        self, use_case: AuthenticateSession, uow: FakeUnitOfWork
    ) -> None:
        with pytest.raises(InvalidSessionError):
            await use_case(AuthenticateSessionQueryDTO(None))

        assert not uow.entered

    async def test_a_malformed_token_is_rejected_as_an_invalid_session(
        self, use_case: AuthenticateSession, uow: FakeUnitOfWork
    ) -> None:
        # A uniform 401: a validation error would let a caller tell a malformed
        # token from an unknown one (specification section 5.3, Rejection).
        with pytest.raises(InvalidSessionError):
            await use_case(AuthenticateSessionQueryDTO("not-base64"))

        assert not uow.entered

    async def test_a_malformed_token_is_absent_from_the_traceback(
        self, use_case: AuthenticateSession
    ) -> None:
        with pytest.raises(InvalidSessionError) as raised:
            await use_case(AuthenticateSessionQueryDTO(_REJECTED_VALUE))

        # The traceback is what a log record carries.
        rendered = "".join(traceback.format_exception(raised.value))
        assert _REJECTED_VALUE not in rendered

    async def test_an_expired_token_is_absent_from_the_traceback(
        self, use_case: AuthenticateSession, store_session: StoreSession
    ) -> None:
        token, _ = await store_session(last_used_ago=SESSION_IDLE_TIMEOUT)

        with pytest.raises(InvalidSessionError) as raised:
            await use_case(AuthenticateSessionQueryDTO(token.value))

        rendered = "".join(traceback.format_exception(raised.value))
        assert token.value not in rendered

    async def test_a_session_idle_for_the_timeout_is_rejected(
        self,
        use_case: AuthenticateSession,
        uow: FakeUnitOfWork,
        store_session: StoreSession,
    ) -> None:
        token, _ = await store_session(last_used_ago=SESSION_IDLE_TIMEOUT)

        with pytest.raises(InvalidSessionError):
            await use_case(AuthenticateSessionQueryDTO(token.value))

        assert not uow.committed

    async def test_an_expired_session_is_not_refreshed(
        self,
        use_case: AuthenticateSession,
        uow: FakeUnitOfWork,
        store_session: StoreSession,
    ) -> None:
        token, session = await store_session(last_used_ago=SESSION_IDLE_TIMEOUT)

        with pytest.raises(InvalidSessionError):
            await use_case(AuthenticateSessionQueryDTO(token.value))

        stored = await uow.sessions.find_by_token_hash(session.token_hash)
        assert stored is not None
        assert stored.last_used_at == session.last_used_at
        assert not uow.committed

    async def test_a_session_open_for_the_absolute_lifetime_is_rejected(
        self,
        use_case: AuthenticateSession,
        uow: FakeUnitOfWork,
        store_session: StoreSession,
    ) -> None:
        # Just used, so neither the idle timeout nor recording the use rejects it.
        token, _ = await store_session(issued_ago=SESSION_ABSOLUTE_LIFETIME)

        with pytest.raises(InvalidSessionError):
            await use_case(AuthenticateSessionQueryDTO(token.value))

        assert not uow.committed

    async def test_a_session_open_for_just_under_the_absolute_lifetime_is_valid(
        self, use_case: AuthenticateSession, store_session: StoreSession
    ) -> None:
        token, session = await store_session(
            issued_ago=SESSION_ABSOLUTE_LIFETIME - timedelta(seconds=1)
        )

        authenticated = await use_case(AuthenticateSessionQueryDTO(token.value))

        assert authenticated.user_id == session.user_id.value


class TestUseRecording:
    async def test_a_use_is_recorded_once_the_interval_has_passed(
        self,
        use_case: AuthenticateSession,
        uow: FakeUnitOfWork,
        clock: FakeClock,
        store_session: StoreSession,
    ) -> None:
        token, session = await store_session(
            last_used_ago=SESSION_USE_RECORDING_INTERVAL
        )

        await use_case(AuthenticateSessionQueryDTO(token.value))

        stored = await uow.sessions.find_by_token_hash(session.token_hash)
        assert stored is not None
        assert stored.last_used_at == clock.now()
        assert uow.committed

    async def test_a_use_within_the_interval_writes_nothing(
        self,
        use_case: AuthenticateSession,
        uow: FakeUnitOfWork,
        store_session: StoreSession,
    ) -> None:
        # Otherwise every request would write to the database.
        token, session = await store_session(
            last_used_ago=SESSION_USE_RECORDING_INTERVAL - timedelta(seconds=1)
        )

        await use_case(AuthenticateSessionQueryDTO(token.value))

        stored = await uow.sessions.find_by_token_hash(session.token_hash)
        assert stored is not None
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
        self,
        use_case: AuthenticateSession,
        clock: FakeClock,
        store_session: StoreSession,
        last_used_ago: timedelta,
    ) -> None:
        token, _ = await store_session(last_used_ago=last_used_ago)
        await use_case(AuthenticateSessionQueryDTO(token.value))

        clock.advance(timedelta(minutes=14))

        await use_case(AuthenticateSessionQueryDTO(token.value))

    @_LAST_USES_BEFORE_A_REQUEST
    async def test_a_session_expires_15_minutes_after_the_last_request(
        self,
        use_case: AuthenticateSession,
        clock: FakeClock,
        store_session: StoreSession,
        last_used_ago: timedelta,
    ) -> None:
        token, _ = await store_session(last_used_ago=last_used_ago)
        await use_case(AuthenticateSessionQueryDTO(token.value))

        clock.advance(SESSION_IDLE_TIMEOUT)

        with pytest.raises(InvalidSessionError):
            await use_case(AuthenticateSessionQueryDTO(token.value))
