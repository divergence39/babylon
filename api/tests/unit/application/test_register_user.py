import base64
from typing import Any

import pytest

from babylon.auth.application.register_user import (
    RegisterUser,
    RegisterUserCommandDTO,
)
from babylon.auth.domain.exceptions import (
    AuthenticationKeyValidationError,
    KdfConfigurationValidationError,
    MasterPasswordSaltValidationError,
    UserAlreadyExistsError,
    UsernameHashValidationError,
)
from babylon.auth.domain.value_objects import (
    AggregateVersion,
    AuthenticationKey,
    KdfConfiguration,
    UserId,
    UsernameHash,
)

from .conftest import AUTHENTICATION_KEY, USERNAME_HASH
from .fakes import (
    FakeAuthenticationVerifierDeriver,
    FakeUnitOfWork,
    FakeUsernameIndexer,
)


def _command(**overrides: Any) -> RegisterUserCommandDTO:
    return RegisterUserCommandDTO(**{
        "username_hash": USERNAME_HASH,
        "authentication_key": AUTHENTICATION_KEY,
        "salt": "Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2M=",
        "kdf_memory_kb": 65536,
        "kdf_iterations": 3,
        "kdf_parallelism": 4,
        **overrides,
    })


@pytest.fixture
def use_case(
    uow: FakeUnitOfWork,
    verifier_deriver: FakeAuthenticationVerifierDeriver,
    username_indexer: FakeUsernameIndexer,
) -> RegisterUser:
    return RegisterUser(uow, verifier_deriver, username_indexer)


class TestRegisterUser:
    async def test_a_registered_user_is_stored_under_the_index_of_the_lookup_value(
        self,
        use_case: RegisterUser,
        uow: FakeUnitOfWork,
        username_indexer: FakeUsernameIndexer,
    ) -> None:
        response = await use_case(_command())

        assert uow.committed
        user = await uow.users.find_by_username_index(
            username_indexer.compute_index(UsernameHash(USERNAME_HASH))
        )
        assert user is not None
        assert user.id.value == response.user_id
        assert user.username_index.value != USERNAME_HASH

    async def test_the_verifier_of_the_key_is_stored_and_not_the_key(
        self,
        use_case: RegisterUser,
        uow: FakeUnitOfWork,
        verifier_deriver: FakeAuthenticationVerifierDeriver,
        username_indexer: FakeUsernameIndexer,
    ) -> None:
        await use_case(_command())

        user = await uow.users.find_by_username_index(
            username_indexer.compute_index(UsernameHash(USERNAME_HASH))
        )
        expected = verifier_deriver.derive_verifier(
            AuthenticationKey(AUTHENTICATION_KEY)
        )
        assert user is not None
        assert user.authentication_verifier == expected
        assert user.authentication_verifier.value != AUTHENTICATION_KEY

    async def test_the_salt_and_the_kdf_parameters_of_the_client_are_stored(
        self, use_case: RegisterUser, uow: FakeUnitOfWork
    ) -> None:
        # A replaced value would make the client derive another key at login.
        salt = base64.b64encode(b"D" * 32).decode()

        response = await use_case(
            _command(
                salt=salt,
                kdf_memory_kb=100_000,
                kdf_iterations=5,
                kdf_parallelism=2,
            )
        )

        user = await uow.users.find_by_id_for_update(UserId(response.user_id))
        assert user is not None
        assert user.salt.value == salt
        assert user.kdf_configuration == KdfConfiguration("argon2id", 100_000, 5, 2)

    async def test_a_registered_user_starts_at_version_1(
        self, use_case: RegisterUser, uow: FakeUnitOfWork
    ) -> None:
        response = await use_case(_command())

        user = await uow.users.find_by_id_for_update(UserId(response.user_id))
        assert user is not None
        assert user.version == AggregateVersion(1)

    @pytest.mark.usefixtures("existing_user")
    async def test_a_taken_username_is_rejected(
        self, use_case: RegisterUser, uow: FakeUnitOfWork
    ) -> None:
        with pytest.raises(UserAlreadyExistsError):
            await use_case(_command())

        assert not uow.committed

    @pytest.mark.parametrize(
        ("invalid_input", "error"),
        [
            pytest.param(
                {"username_hash": "a"}, UsernameHashValidationError, id="username-hash"
            ),
            pytest.param(
                {"authentication_key": "a"}, AuthenticationKeyValidationError, id="key"
            ),
            pytest.param({"salt": "a"}, MasterPasswordSaltValidationError, id="salt"),
            pytest.param(
                {"kdf_memory_kb": 1}, KdfConfigurationValidationError, id="kdf"
            ),
        ],
    )
    async def test_invalid_input_is_rejected(
        self,
        use_case: RegisterUser,
        uow: FakeUnitOfWork,
        invalid_input: dict[str, Any],
        error: type[Exception],
    ) -> None:
        with pytest.raises(error):
            await use_case(_command(**invalid_input))

        assert not uow.committed
