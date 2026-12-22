import base64
import uuid

import pytest

from babylon.auth.application.get_login_options import (
    GetLoginOptions,
    GetLoginOptionsQueryDTO,
    GetLoginOptionsResponseDTO,
)
from babylon.auth.domain.entities import User
from babylon.auth.domain.exceptions import UsernameHashValidationError
from babylon.auth.domain.value_objects import (
    DEFAULT_KDF_CONFIGURATION,
    AggregateVersion,
    AuthenticationKey,
    KdfConfiguration,
    MasterPasswordSalt,
    UserId,
    UsernameHash,
    UsernameIndex,
)

from .conftest import USERNAME_HASH, BuildUser
from .fakes import (
    FakeAuthenticationVerifierDeriver,
    FakeUnitOfWork,
    FakeUsernameIndexer,
    StubFallbackSaltGenerator,
)


@pytest.fixture
def use_case(
    uow: FakeUnitOfWork,
    salt_generator: StubFallbackSaltGenerator,
    username_indexer: FakeUsernameIndexer,
) -> GetLoginOptions:
    return GetLoginOptions(uow, salt_generator, username_indexer)


class TestGetLoginOptions:
    async def test_get_login_options_user_exists(
        self,
        use_case: GetLoginOptions,
        uow: FakeUnitOfWork,
        salt_generator: StubFallbackSaltGenerator,
        username_indexer: FakeUsernameIndexer,
        user_factory: BuildUser,
    ) -> None:
        valid_base64_salt = "UkVBTF9TQUxUX1ZBTFVFXzEyM19SRUFMX1NBTFRfMTI="
        existing_user = user_factory(
            USERNAME_HASH, salt=valid_base64_salt, kdf_mem=100000
        )
        await uow.users.add(existing_user)
        await uow.commit()

        dto = GetLoginOptionsQueryDTO(username_hash=USERNAME_HASH)

        response = await use_case(dto)
        assert isinstance(response, GetLoginOptionsResponseDTO)
        assert response.salt == valid_base64_salt
        assert response.kdf_memory_kb == 100000
        assert response.kdf_iterations == 3
        assert response.kdf_parallelism == 4
        assert salt_generator.calls == []
        assert username_indexer.calls == [UsernameHash(USERNAME_HASH)]
        assert not uow.committed

    async def test_get_login_options_user_does_not_exist(
        self,
        use_case: GetLoginOptions,
        uow: FakeUnitOfWork,
        salt_generator: StubFallbackSaltGenerator,
    ) -> None:
        dto = GetLoginOptionsQueryDTO(username_hash=USERNAME_HASH)

        response = await use_case(dto)
        assert isinstance(response, GetLoginOptionsResponseDTO)
        assert response.salt == salt_generator.SALT.value
        # The decoy salt keeps being derived from the lookup value, not the index.
        assert salt_generator.calls == [UsernameHash(USERNAME_HASH)]
        assert response.kdf_memory_kb == DEFAULT_KDF_CONFIGURATION.memory_kb
        assert response.kdf_iterations == DEFAULT_KDF_CONFIGURATION.iterations
        assert response.kdf_parallelism == DEFAULT_KDF_CONFIGURATION.parallelism
        assert not uow.committed

    async def test_user_stored_under_the_raw_lookup_value_is_not_found(
        self,
        use_case: GetLoginOptions,
        uow: FakeUnitOfWork,
        salt_generator: StubFallbackSaltGenerator,
        verifier_deriver: FakeAuthenticationVerifierDeriver,
        authentication_key: str,
    ) -> None:
        """The lookup must query the index, never the value sent by the client."""
        user_keyed_by_lookup_value = User(
            id=UserId(uuid.uuid7()),
            version=AggregateVersion(1),
            username_index=UsernameIndex(USERNAME_HASH),
            salt=MasterPasswordSalt(base64.b64encode(b"B" * 32).decode()),
            authentication_verifier=verifier_deriver.derive_verifier(
                AuthenticationKey(authentication_key)
            ),
            kdf_configuration=KdfConfiguration("argon2id", 100000, 3, 4),
        )
        await uow.users.add(user_keyed_by_lookup_value)
        await uow.commit()

        response = await use_case(GetLoginOptionsQueryDTO(username_hash=USERNAME_HASH))

        assert response.salt == salt_generator.SALT.value

    async def test_invalid_lookup_value_is_rejected_before_indexing(
        self,
        use_case: GetLoginOptions,
        uow: FakeUnitOfWork,
        username_indexer: FakeUsernameIndexer,
    ) -> None:
        with pytest.raises(UsernameHashValidationError):
            await use_case(GetLoginOptionsQueryDTO(username_hash="a"))

        assert username_indexer.calls == []
        assert not uow.entered
