import pytest

from babylon.auth.application.authenticate import (
    AuthenticateUser,
    AuthenticateUserQueryDTO,
    AuthenticateUserResponseDTO,
)
from babylon.auth.domain.exceptions import (
    AuthenticationKeyValidationError,
    InvalidCredentialsError,
    UsernameHashValidationError,
)
from babylon.auth.domain.value_objects import AuthenticationKey, UsernameHash

EXISTING_USERNAME_HASH = "MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8="
UNKNOWN_USERNAME_HASH = "ziciPa56GT7tKXHt5xua255MCsQAAjsFQEQFfWcZyUU="


@pytest.fixture
async def existing_user(uow, user_factory):
    user = user_factory(EXISTING_USERNAME_HASH)
    await uow.users.add(user)
    return user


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
        dto = AuthenticateUserQueryDTO(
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
        dto = AuthenticateUserQueryDTO(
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
    async def test_the_session_is_stored_under_the_hash_of_the_token_not_the_token(
        self, use_case, uow, session_token_service, authentication_key
    ):
        dto = AuthenticateUserQueryDTO(
            username_hash=EXISTING_USERNAME_HASH, authentication_key=authentication_key
        )

        await use_case(dto)

        (token,) = session_token_service.issued
        assert session_token_service.hashed == [token]
        stored_hash = session_token_service.hash_token(token)
        assert stored_hash.value != token.value
        assert await uow.sessions.find_by_token_hash(stored_hash) is not None

    @pytest.mark.usefixtures("existing_user")
    async def test_every_login_opens_a_new_session(
        self, use_case, uow, session_token_service, authentication_key
    ):
        dto = AuthenticateUserQueryDTO(
            username_hash=EXISTING_USERNAME_HASH, authentication_key=authentication_key
        )

        first = await use_case(dto)
        second = await use_case(dto)

        assert first.session_token != second.session_token
        for token in session_token_service.issued:
            hashed = session_token_service.hash_token(token)
            assert await uow.sessions.find_by_token_hash(hashed) is not None

    @pytest.mark.usefixtures("existing_user")
    async def test_the_response_repr_does_not_reveal_the_session_token(
        self, use_case, authentication_key
    ):
        dto = AuthenticateUserQueryDTO(
            username_hash=EXISTING_USERNAME_HASH, authentication_key=authentication_key
        )

        response = await use_case(dto)

        assert response.session_token not in repr(response)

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
        dto = AuthenticateUserQueryDTO(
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
        dto = AuthenticateUserQueryDTO(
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
        dto = AuthenticateUserQueryDTO(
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
        dto = AuthenticateUserQueryDTO(
            username_hash=username_hash,
            authentication_key="$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$YQ",
        )

        with pytest.raises(AuthenticationKeyValidationError):
            await use_case(dto)

        assert not uow.rolled_back

    async def test_a_malformed_username_hash_is_rejected_before_computing_the_index(
        self, use_case, uow, username_indexer, authentication_key
    ):
        dto = AuthenticateUserQueryDTO(
            username_hash="a", authentication_key=authentication_key
        )

        with pytest.raises(UsernameHashValidationError):
            await use_case(dto)

        assert username_indexer.calls == []
        assert not uow.rolled_back
