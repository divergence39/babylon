import base64
import hashlib
from datetime import datetime, timedelta

import pytest

from babylon.auth.application.authenticate import (
    AuthenticateUser,
    AuthenticateUserCommandDTO,
    AuthenticateUserResponseDTO,
)
from babylon.auth.domain.entities import (
    SESSION_ABSOLUTE_LIFETIME,
    SESSION_IDLE_TIMEOUT,
    Session,
)
from babylon.auth.domain.exceptions import (
    AuthenticationKeyValidationError,
    InvalidCredentialsError,
    UsernameHashValidationError,
)
from babylon.auth.domain.value_objects import (
    AuthenticationKey,
    SessionTokenHash,
    UserId,
    UsernameHash,
)

from .fakes import FakeUnitOfWork

EXISTING_USERNAME_HASH = "MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8="
UNKNOWN_USERNAME_HASH = "ziciPa56GT7tKXHt5xua255MCsQAAjsFQEQFfWcZyUU="


@pytest.fixture
async def existing_user(uow, user_factory):
    user = user_factory(EXISTING_USERNAME_HASH)
    await uow.users.add(user)
    return user


async def _store_session(
    uow: FakeUnitOfWork,
    label: str,
    user_id: UserId,
    issued_at: datetime,
    last_used_at: datetime,
) -> SessionTokenHash:
    digest = hashlib.sha256(label.encode()).digest()
    token_hash = SessionTokenHash(base64.b64encode(digest).decode())
    await uow.sessions.add(Session(token_hash, user_id, issued_at, last_used_at))
    return token_hash


@pytest.fixture
def use_case(uow, verifier_deriver, username_indexer, session_token_service, clock):
    return AuthenticateUser(
        uow, verifier_deriver, username_indexer, session_token_service, clock
    )


class TestAuthenticateUser:
    @pytest.mark.usefixtures("existing_user")
    async def test_the_users_authentication_key_authenticates_them(
        self,
        use_case,
        uow,
        username_indexer,
        session_token_service,
        authentication_key,
    ):
        dto = AuthenticateUserCommandDTO(
            username_hash=EXISTING_USERNAME_HASH, authentication_key=authentication_key
        )

        response = await use_case(dto)

        assert isinstance(response, AuthenticateUserResponseDTO)
        assert response.session_token == session_token_service.issued[0].value
        assert username_indexer.calls == [UsernameHash(EXISTING_USERNAME_HASH)]
        assert uow.committed

    async def test_authenticating_opens_a_session_for_the_user(
        self,
        use_case,
        uow,
        clock,
        session_token_service,
        existing_user,
        authentication_key,
    ):
        dto = AuthenticateUserCommandDTO(
            username_hash=EXISTING_USERNAME_HASH, authentication_key=authentication_key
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

    @pytest.mark.usefixtures("existing_user")
    async def test_every_login_opens_a_new_session(
        self, use_case, uow, session_token_service, authentication_key
    ):
        dto = AuthenticateUserCommandDTO(
            username_hash=EXISTING_USERNAME_HASH, authentication_key=authentication_key
        )

        first = await use_case(dto)
        second = await use_case(dto)

        assert first.session_token != second.session_token
        for token in session_token_service.issued:
            hashed = session_token_service.hash_token(token)
            assert await uow.sessions.find_by_token_hash(hashed) is not None

    async def test_an_unknown_user_is_rejected_after_deriving_the_verifier(
        self,
        use_case,
        uow,
        verifier_deriver,
        username_indexer,
        session_token_service,
        authentication_key,
    ):
        # Skipping the derivation for unknown users would make their
        # rejection measurably faster than a wrong key for a real user.
        dto = AuthenticateUserCommandDTO(
            username_hash=UNKNOWN_USERNAME_HASH, authentication_key=authentication_key
        )

        with pytest.raises(InvalidCredentialsError):
            await use_case(dto)

        assert verifier_deriver.calls == [AuthenticationKey(authentication_key)]
        assert username_indexer.calls == [UsernameHash(UNKNOWN_USERNAME_HASH)]
        assert session_token_service.issued == []
        assert not uow.committed
        assert uow.rolled_back

    @pytest.mark.usefixtures("existing_user")
    async def test_a_wrong_key_is_rejected_without_opening_a_session(
        self, use_case, uow, session_token_service, other_authentication_key
    ):
        dto = AuthenticateUserCommandDTO(
            username_hash=EXISTING_USERNAME_HASH,
            authentication_key=other_authentication_key,
        )

        with pytest.raises(InvalidCredentialsError):
            await use_case(dto)

        assert session_token_service.issued == []
        assert not uow.committed
        assert uow.rolled_back

    async def test_the_stored_verifier_replayed_as_a_key_is_rejected(
        self, use_case, existing_user
    ):
        """Issue #32: what the database holds is not enough to authenticate."""
        dto = AuthenticateUserCommandDTO(
            username_hash=EXISTING_USERNAME_HASH,
            authentication_key=existing_user.authentication_verifier.value,
        )

        with pytest.raises(InvalidCredentialsError):
            await use_case(dto)

    @pytest.mark.usefixtures("existing_user")
    @pytest.mark.parametrize(
        "username_hash", [EXISTING_USERNAME_HASH, UNKNOWN_USERNAME_HASH]
    )
    async def test_a_malformed_key_is_rejected_before_looking_up_the_user(
        self, use_case, uow, username_hash
    ):
        # A validation error raised after the lookup would reveal who exists.
        dto = AuthenticateUserCommandDTO(
            username_hash=username_hash,
            authentication_key="$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$YQ",
        )

        with pytest.raises(AuthenticationKeyValidationError):
            await use_case(dto)

        assert not uow.rolled_back

    async def test_a_malformed_username_hash_is_rejected_before_computing_the_index(
        self, use_case, uow, username_indexer, authentication_key
    ):
        dto = AuthenticateUserCommandDTO(
            username_hash="a", authentication_key=authentication_key
        )

        with pytest.raises(UsernameHashValidationError):
            await use_case(dto)

        assert username_indexer.calls == []
        assert not uow.rolled_back


class TestExpiredSessionCleanup:
    @pytest.fixture
    def dto(self, authentication_key):
        return AuthenticateUserCommandDTO(
            username_hash=EXISTING_USERNAME_HASH, authentication_key=authentication_key
        )

    async def test_a_login_deletes_the_users_idle_expired_sessions(
        self, use_case, uow, clock, existing_user, dto
    ):
        now = clock.now()
        idle = await _store_session(
            uow,
            "idle",
            existing_user.id,
            issued_at=now - SESSION_IDLE_TIMEOUT,
            last_used_at=now - SESSION_IDLE_TIMEOUT,
        )

        await use_case(dto)

        assert await uow.sessions.find_by_token_hash(idle) is None

    async def test_a_login_deletes_the_users_absolute_expired_sessions(
        self, use_case, uow, clock, existing_user, dto
    ):
        now = clock.now()
        # Used a moment ago, but issued longer ago than the absolute lifetime.
        old = await _store_session(
            uow,
            "old",
            existing_user.id,
            issued_at=now - SESSION_ABSOLUTE_LIFETIME,
            last_used_at=now - timedelta(seconds=1),
        )

        await use_case(dto)

        assert await uow.sessions.find_by_token_hash(old) is None

    async def test_a_login_keeps_a_session_one_second_short_of_the_idle_timeout(
        self, use_case, uow, clock, existing_user, dto
    ):
        now = clock.now()
        almost_idle = await _store_session(
            uow,
            "almost-idle",
            existing_user.id,
            issued_at=now - timedelta(hours=1),
            last_used_at=now - SESSION_IDLE_TIMEOUT + timedelta(seconds=1),
        )

        await use_case(dto)

        assert await uow.sessions.find_by_token_hash(almost_idle) is not None

    async def test_a_login_keeps_a_session_one_second_short_of_the_absolute_lifetime(
        self, use_case, uow, clock, existing_user, dto
    ):
        now = clock.now()
        almost_old = await _store_session(
            uow,
            "almost-old",
            existing_user.id,
            issued_at=now - SESSION_ABSOLUTE_LIFETIME + timedelta(seconds=1),
            last_used_at=now - timedelta(seconds=1),
        )

        await use_case(dto)

        assert await uow.sessions.find_by_token_hash(almost_old) is not None

    async def test_the_new_session_survives_the_cleanup(
        self, use_case, uow, clock, existing_user, session_token_service, dto
    ):
        long_ago = clock.now() - SESSION_ABSOLUTE_LIFETIME
        await _store_session(uow, "old", existing_user.id, long_ago, long_ago)

        await use_case(dto)

        (token,) = session_token_service.issued
        new_session = await uow.sessions.find_by_token_hash(
            session_token_service.hash_token(token)
        )
        assert new_session is not None
        assert [
            s.token_hash for s in await uow.sessions.find_all_of_user(existing_user.id)
        ] == [new_session.token_hash]
