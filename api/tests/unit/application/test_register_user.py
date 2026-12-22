from typing import Any

import pytest

from babylon.auth.application.register import (
    RegisterUser,
    RegisterUserCommandDTO,
    RegisterUserResponseDTO,
)
from babylon.auth.domain.exceptions import (
    AuthenticationKeyValidationError,
    UserAlreadyExistsError,
    UsernameHashValidationError,
)
from babylon.auth.domain.value_objects import AuthenticationKey, UsernameHash

from .conftest import USERNAME_HASH
from .fakes import (
    FakeAuthenticationVerifierDeriver,
    FakeUnitOfWork,
    FakeUsernameIndexer,
)


def _command(authentication_key: str, **overrides: Any) -> RegisterUserCommandDTO:
    return RegisterUserCommandDTO(**{
        "username_hash": USERNAME_HASH,
        "authentication_key": authentication_key,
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
    async def test_registered_user_is_stored_under_the_index_of_the_lookup_value(
        self,
        use_case: RegisterUser,
        uow: FakeUnitOfWork,
        username_indexer: FakeUsernameIndexer,
        authentication_key: str,
    ) -> None:
        response = await use_case(_command(authentication_key))

        assert isinstance(response, RegisterUserResponseDTO)
        assert uow.committed
        user = await uow.users.find_by_username_index(
            username_indexer.compute_index(UsernameHash(USERNAME_HASH))
        )
        assert user is not None
        assert user.id.value == response.user_id
        assert user.username_index.value != USERNAME_HASH

    async def test_stores_the_verifier_of_the_key_and_not_the_key(
        self,
        use_case: RegisterUser,
        uow: FakeUnitOfWork,
        verifier_deriver: FakeAuthenticationVerifierDeriver,
        username_indexer: FakeUsernameIndexer,
        authentication_key: str,
    ) -> None:
        await use_case(_command(authentication_key))

        user = await uow.users.find_by_username_index(
            username_indexer.compute_index(UsernameHash(USERNAME_HASH))
        )
        expected = verifier_deriver.derive_verifier(
            AuthenticationKey(authentication_key)
        )
        assert user is not None
        assert user.authentication_verifier == expected
        assert user.authentication_verifier.value != authentication_key

    @pytest.mark.usefixtures("existing_user")
    async def test_register_user_username_already_exists(
        self, use_case: RegisterUser, uow: FakeUnitOfWork, authentication_key: str
    ) -> None:
        with pytest.raises(UserAlreadyExistsError):
            await use_case(_command(authentication_key))

        assert not uow.committed
        assert uow.rolled_back

    async def test_register_user_invalid_domain_details(
        self,
        use_case: RegisterUser,
        uow: FakeUnitOfWork,
        username_indexer: FakeUsernameIndexer,
        authentication_key: str,
    ) -> None:
        command = _command(authentication_key, username_hash="a")

        with pytest.raises(UsernameHashValidationError):
            await use_case(command)

        assert username_indexer.calls == []
        assert not uow.committed
        assert not uow.rolled_back

    async def test_a_malformed_key_is_rejected_before_any_persistence(
        self, use_case: RegisterUser, uow: FakeUnitOfWork
    ) -> None:
        with pytest.raises(AuthenticationKeyValidationError):
            await use_case(_command("not-a-key"))

        assert not uow.committed
        assert not uow.rolled_back
