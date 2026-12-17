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


class TestAuthenticateUser:
    async def test_the_users_authentication_key_authenticates_them(
        self,
        uow,
        verifier_deriver,
        username_indexer,
        existing_user,
        authentication_key,
    ):
        use_case = AuthenticateUser(uow, verifier_deriver, username_indexer)
        dto = AuthenticateUserQueryDTO(
            username_hash=EXISTING_USERNAME_HASH, authentication_key=authentication_key
        )

        response = await use_case(dto)

        assert isinstance(response, AuthenticateUserResponseDTO)
        assert response.user_id == existing_user.id.value
        assert username_indexer.calls == [UsernameHash(EXISTING_USERNAME_HASH)]
        assert not uow.committed

    async def test_an_unknown_user_is_rejected_after_deriving_the_verifier(
        self, uow, verifier_deriver, username_indexer, authentication_key
    ):
        # Skipping the derivation for unknown users would make their
        # rejection measurably faster than a wrong key for a real user.
        use_case = AuthenticateUser(uow, verifier_deriver, username_indexer)
        dto = AuthenticateUserQueryDTO(
            username_hash=UNKNOWN_USERNAME_HASH, authentication_key=authentication_key
        )

        with pytest.raises(InvalidCredentialsError):
            await use_case(dto)

        assert verifier_deriver.calls == [AuthenticationKey(authentication_key)]
        assert username_indexer.calls == [UsernameHash(UNKNOWN_USERNAME_HASH)]
        assert not uow.committed
        assert uow.rolled_back

    @pytest.mark.usefixtures("existing_user")
    async def test_a_wrong_key_is_rejected(
        self, uow, verifier_deriver, username_indexer, other_authentication_key
    ):
        use_case = AuthenticateUser(uow, verifier_deriver, username_indexer)
        dto = AuthenticateUserQueryDTO(
            username_hash=EXISTING_USERNAME_HASH,
            authentication_key=other_authentication_key,
        )

        with pytest.raises(InvalidCredentialsError):
            await use_case(dto)

        assert not uow.committed
        assert uow.rolled_back

    async def test_the_stored_verifier_replayed_as_a_key_is_rejected(
        self, uow, verifier_deriver, username_indexer, existing_user
    ):
        """Issue #32: what the database holds is not enough to authenticate."""
        use_case = AuthenticateUser(uow, verifier_deriver, username_indexer)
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
        self, uow, verifier_deriver, username_indexer, username_hash
    ):
        # A validation error raised after the lookup would reveal who exists.
        use_case = AuthenticateUser(uow, verifier_deriver, username_indexer)
        dto = AuthenticateUserQueryDTO(
            username_hash=username_hash,
            authentication_key="$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$YQ",
        )

        with pytest.raises(AuthenticationKeyValidationError):
            await use_case(dto)

        assert not uow.rolled_back

    async def test_a_malformed_username_hash_is_rejected_before_computing_the_index(
        self, uow, verifier_deriver, username_indexer, authentication_key
    ):
        use_case = AuthenticateUser(uow, verifier_deriver, username_indexer)
        dto = AuthenticateUserQueryDTO(
            username_hash="a", authentication_key=authentication_key
        )

        with pytest.raises(UsernameHashValidationError):
            await use_case(dto)

        assert username_indexer.calls == []
        assert not uow.rolled_back
