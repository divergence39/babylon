from typing import Any

import pytest

from babylon.auth.application.register import (
    RegisterUser,
    RegisterUserCommandDTO,
    RegisterUserResponseDTO,
)
from babylon.auth.domain.exceptions import (
    AuthenticationKeyValidationError,
    UsernameHashValidationError,
)
from babylon.auth.domain.ports.user_repository import UserAlreadyExistsError
from babylon.auth.domain.value_objects import AuthenticationKey, UsernameHash

USERNAME_HASH = "MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8="


def _command(authentication_key: str, **overrides: Any) -> RegisterUserCommandDTO:
    return RegisterUserCommandDTO(**{
        "username_hash": USERNAME_HASH,
        "authentication_key": authentication_key,
        "salt": "Y29ycmVjdF9zYWx0X3ZhbHVlX2hlcmU=",
        "kdf_memory_kb": 65536,
        "kdf_iterations": 3,
        "kdf_parallelism": 4,
        **overrides,
    })


class TestRegisterUser:
    async def test_register_user_happy_path(
        self, uow, verifier_deriver, username_indexer, authentication_key
    ):
        use_case = RegisterUser(uow, verifier_deriver, username_indexer)

        response = await use_case(_command(authentication_key))

        assert isinstance(response, RegisterUserResponseDTO)
        assert uow.committed
        user = await uow.users.find_by_username_index(
            username_indexer.compute_index(UsernameHash(USERNAME_HASH))
        )
        assert user is not None
        assert user.id.value == response.user_id

    async def test_stores_the_index_of_the_lookup_value_and_not_the_lookup_value(
        self, uow, verifier_deriver, username_indexer, authentication_key
    ):
        use_case = RegisterUser(uow, verifier_deriver, username_indexer)

        await use_case(_command(authentication_key))

        user = await uow.users.find_by_username_index(
            username_indexer.compute_index(UsernameHash(USERNAME_HASH))
        )
        assert user is not None
        assert user.username_index.value != USERNAME_HASH

    async def test_stores_the_verifier_of_the_key_and_not_the_key(
        self, uow, verifier_deriver, username_indexer, authentication_key
    ):
        use_case = RegisterUser(uow, verifier_deriver, username_indexer)

        await use_case(_command(authentication_key))

        user = await uow.users.find_by_username_index(
            username_indexer.compute_index(UsernameHash(USERNAME_HASH))
        )
        expected = verifier_deriver.derive_verifier(
            AuthenticationKey(authentication_key)
        )
        assert user.authentication_verifier == expected
        assert user.authentication_verifier.value != authentication_key

    async def test_register_user_username_already_exists(
        self, uow, verifier_deriver, username_indexer, authentication_key, user_factory
    ):
        await uow.users.add(user_factory(USERNAME_HASH))
        use_case = RegisterUser(uow, verifier_deriver, username_indexer)

        with pytest.raises(UserAlreadyExistsError):
            await use_case(_command(authentication_key))

        assert not uow.committed
        assert uow.rolled_back

    async def test_register_user_invalid_domain_details(
        self, uow, verifier_deriver, username_indexer, authentication_key
    ):
        use_case = RegisterUser(uow, verifier_deriver, username_indexer)
        command = _command(authentication_key, username_hash="a")

        with pytest.raises(UsernameHashValidationError):
            await use_case(command)

        assert username_indexer.calls == []
        assert not uow.committed
        assert not uow.rolled_back

    async def test_a_malformed_key_is_rejected_before_any_persistence(
        self, uow, verifier_deriver, username_indexer
    ):
        use_case = RegisterUser(uow, verifier_deriver, username_indexer)

        with pytest.raises(AuthenticationKeyValidationError):
            await use_case(_command("not-a-key"))

        assert not uow.committed
        assert not uow.rolled_back
