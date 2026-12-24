from datetime import timedelta

import pytest

from babylon.auth.application.authenticate_user import (
    AuthenticateUser,
    AuthenticateUserCommandDTO,
)
from babylon.auth.domain.entities import (
    SESSION_ABSOLUTE_LIFETIME,
    SESSION_IDLE_TIMEOUT,
    Session,
    User,
)
from babylon.auth.domain.exceptions import (
    AuthenticationKeyValidationError,
    InvalidCredentialsError,
    UsernameHashValidationError,
)
from babylon.auth.domain.value_objects import (
    AuthenticationKey,
    SessionToken,
    UsernameHash,
)
from tests.fake_clock import FakeClock

from .conftest import (
    AUTHENTICATION_KEY,
    OTHER_AUTHENTICATION_KEY,
    USERNAME_HASH,
    StoreSession,
)
from .fakes import (
    FakeAuthenticationVerifierDeriver,
    FakeSessionTokenService,
    FakeUnitOfWork,
    FakeUsernameIndexer,
)

UNKNOWN_USERNAME_HASH = "a" * 42 + "A="


class _CleanupError(Exception):
    """Stands for a storage failure while the expired sessions are deleted."""


@pytest.fixture
def use_case(
    uow: FakeUnitOfWork,
    verifier_deriver: FakeAuthenticationVerifierDeriver,
    username_indexer: FakeUsernameIndexer,
    session_token_service: FakeSessionTokenService,
    clock: FakeClock,
) -> AuthenticateUser:
    return AuthenticateUser(
        uow, verifier_deriver, username_indexer, session_token_service, clock
    )


class TestAuthenticateUser:
    @pytest.mark.usefixtures("existing_user")
    async def test_the_users_authentication_key_authenticates_them(
        self,
        use_case: AuthenticateUser,
        uow: FakeUnitOfWork,
        session_token_service: FakeSessionTokenService,
    ) -> None:
        dto = AuthenticateUserCommandDTO(
            username_hash=USERNAME_HASH, authentication_key=AUTHENTICATION_KEY
        )

        response = await use_case(dto)

        assert response.session_token == session_token_service.issued[0].value
        assert uow.committed

    async def test_authenticating_opens_a_session_for_the_user(
        self,
        use_case: AuthenticateUser,
        uow: FakeUnitOfWork,
        clock: FakeClock,
        session_token_service: FakeSessionTokenService,
        existing_user: User,
    ) -> None:
        dto = AuthenticateUserCommandDTO(
            username_hash=USERNAME_HASH, authentication_key=AUTHENTICATION_KEY
        )

        await use_case(dto)

        (token,) = session_token_service.issued
        session = await uow.sessions.find_by_token_hash(
            session_token_service.hash_token(token)
        )
        assert session is not None
        assert session.user_id == existing_user.id
        assert session.issued_at == clock.now()
        assert session.last_used_at == clock.now()

    async def test_a_stored_index_sent_as_the_lookup_value_is_rejected(
        self, use_case: AuthenticateUser, uow: FakeUnitOfWork, existing_user: User
    ) -> None:
        """Otherwise a database dump would name an account without its username."""
        dto = AuthenticateUserCommandDTO(
            username_hash=existing_user.username_index.value,
            authentication_key=AUTHENTICATION_KEY,
        )

        with pytest.raises(InvalidCredentialsError):
            await use_case(dto)

        assert not uow.committed

    async def test_a_second_login_keeps_the_session_of_the_first(
        self,
        use_case: AuthenticateUser,
        uow: FakeUnitOfWork,
        session_token_service: FakeSessionTokenService,
        existing_user: User,
    ) -> None:
        dto = AuthenticateUserCommandDTO(
            username_hash=USERNAME_HASH, authentication_key=AUTHENTICATION_KEY
        )

        first = await use_case(dto)
        await use_case(dto)

        first_session = await uow.sessions.find_by_token_hash(
            session_token_service.hash_token(SessionToken(first.session_token))
        )
        assert first_session is not None
        assert len(await uow.sessions.find_all_of_user(existing_user.id)) == 2

    async def test_an_unknown_user_is_rejected_without_skipping_the_derivation(
        self,
        use_case: AuthenticateUser,
        uow: FakeUnitOfWork,
        verifier_deriver: FakeAuthenticationVerifierDeriver,
        username_indexer: FakeUsernameIndexer,
    ) -> None:
        # Skipping the derivation for unknown users would make their
        # rejection measurably faster than a wrong key for a real user.
        dto = AuthenticateUserCommandDTO(
            username_hash=UNKNOWN_USERNAME_HASH, authentication_key=AUTHENTICATION_KEY
        )

        with pytest.raises(InvalidCredentialsError):
            await use_case(dto)

        assert verifier_deriver.calls == [AuthenticationKey(AUTHENTICATION_KEY)]
        assert username_indexer.calls == [UsernameHash(UNKNOWN_USERNAME_HASH)]
        assert not uow.committed

    async def test_a_wrong_key_is_rejected_without_opening_a_session(
        self,
        use_case: AuthenticateUser,
        uow: FakeUnitOfWork,
        existing_user: User,
    ) -> None:
        dto = AuthenticateUserCommandDTO(
            username_hash=USERNAME_HASH,
            authentication_key=OTHER_AUTHENTICATION_KEY,
        )

        with pytest.raises(InvalidCredentialsError):
            await use_case(dto)

        assert await uow.sessions.find_all_of_user(existing_user.id) == []
        assert not uow.committed

    async def test_the_stored_verifier_replayed_as_a_key_is_rejected(
        self, use_case: AuthenticateUser, uow: FakeUnitOfWork, existing_user: User
    ) -> None:
        """Issue #32: what the database holds is not enough to authenticate."""
        dto = AuthenticateUserCommandDTO(
            username_hash=USERNAME_HASH,
            authentication_key=existing_user.authentication_verifier.value,
        )

        with pytest.raises(InvalidCredentialsError):
            await use_case(dto)

        assert not uow.committed

    @pytest.mark.usefixtures("existing_user")
    @pytest.mark.parametrize(
        ("username_hash", "authentication_key", "error"),
        [
            pytest.param(
                "a", AUTHENTICATION_KEY, UsernameHashValidationError, id="username-hash"
            ),
            pytest.param(
                USERNAME_HASH,
                "a",
                AuthenticationKeyValidationError,
                id="key-for-a-known-user",
            ),
            pytest.param(
                UNKNOWN_USERNAME_HASH,
                "a",
                AuthenticationKeyValidationError,
                id="key-for-an-unknown-user",
            ),
        ],
    )
    async def test_invalid_input_is_rejected_whether_or_not_the_user_exists(
        self,
        use_case: AuthenticateUser,
        uow: FakeUnitOfWork,
        username_hash: str,
        authentication_key: str,
        error: type[Exception],
    ) -> None:
        dto = AuthenticateUserCommandDTO(
            username_hash=username_hash, authentication_key=authentication_key
        )

        with pytest.raises(error):
            await use_case(dto)

        assert not uow.committed


class TestExpiredSessionCleanup:
    @pytest.fixture
    def dto(self) -> AuthenticateUserCommandDTO:
        return AuthenticateUserCommandDTO(
            username_hash=USERNAME_HASH, authentication_key=AUTHENTICATION_KEY
        )

    @pytest.mark.parametrize(
        ("issued_ago", "last_used_ago"),
        [
            pytest.param(SESSION_IDLE_TIMEOUT, SESSION_IDLE_TIMEOUT, id="idle"),
            pytest.param(SESSION_ABSOLUTE_LIFETIME, timedelta(0), id="too-old"),
        ],
    )
    async def test_a_login_deletes_the_users_expired_sessions(
        self,
        use_case: AuthenticateUser,
        uow: FakeUnitOfWork,
        store_session: StoreSession,
        existing_user: User,
        dto: AuthenticateUserCommandDTO,
        issued_ago: timedelta,
        last_used_ago: timedelta,
    ) -> None:
        _, expired = await store_session(
            user_id=existing_user.id,
            issued_ago=issued_ago,
            last_used_ago=last_used_ago,
        )

        await use_case(dto)

        assert await uow.sessions.find_by_token_hash(expired.token_hash) is None

    async def test_a_login_keeps_the_users_unexpired_sessions(
        self,
        use_case: AuthenticateUser,
        uow: FakeUnitOfWork,
        store_session: StoreSession,
        existing_user: User,
        dto: AuthenticateUserCommandDTO,
    ) -> None:
        # An expired session alongside makes the cleanup actually run.
        await store_session(
            user_id=existing_user.id, last_used_ago=SESSION_IDLE_TIMEOUT
        )
        _, unexpired = await store_session(
            user_id=existing_user.id,
            issued_ago=timedelta(hours=1),
            last_used_ago=timedelta(minutes=1),
        )

        await use_case(dto)

        assert await uow.sessions.find_by_token_hash(unexpired.token_hash) is not None

    async def test_a_failed_cleanup_opens_no_session(
        self,
        use_case: AuthenticateUser,
        uow: FakeUnitOfWork,
        store_session: StoreSession,
        existing_user: User,
        dto: AuthenticateUserCommandDTO,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # Specification section 5.3: the cleanup shares the transaction of the login,
        # so a login whose cleanup fails must not store its session.
        _, expired = await store_session(
            user_id=existing_user.id, last_used_ago=SESSION_IDLE_TIMEOUT
        )

        async def fail_to_delete(session: Session) -> None:
            raise _CleanupError(session.user_id)

        monkeypatch.setattr(uow.sessions, "delete_if_unchanged", fail_to_delete)

        with pytest.raises(_CleanupError):
            await use_case(dto)

        stored = await uow.sessions.find_all_of_user(existing_user.id)
        assert [session.token_hash for session in stored] == [expired.token_hash]
