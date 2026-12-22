import pytest

from babylon.auth.application.get_login_options import (
    GetLoginOptions,
    GetLoginOptionsQueryDTO,
)
from babylon.auth.domain.entities import User
from babylon.auth.domain.exceptions import UsernameHashValidationError
from babylon.auth.domain.value_objects import (
    DEFAULT_KDF_CONFIGURATION,
    UsernameHash,
)

from .conftest import USERNAME_HASH
from .fakes import (
    FakeFallbackSaltGenerator,
    FakeUnitOfWork,
    FakeUsernameIndexer,
)


@pytest.fixture
def use_case(
    uow: FakeUnitOfWork,
    salt_generator: FakeFallbackSaltGenerator,
    username_indexer: FakeUsernameIndexer,
) -> GetLoginOptions:
    return GetLoginOptions(uow, salt_generator, username_indexer)


class TestGetLoginOptions:
    async def test_a_known_user_gets_their_own_login_options(
        self,
        use_case: GetLoginOptions,
        uow: FakeUnitOfWork,
        existing_user: User,
    ) -> None:
        dto = GetLoginOptionsQueryDTO(username_hash=USERNAME_HASH)

        response = await use_case(dto)

        kdf = existing_user.kdf_configuration
        assert response.salt == existing_user.salt.value
        assert response.kdf_memory_kb == kdf.memory_kb
        assert response.kdf_iterations == kdf.iterations
        assert response.kdf_parallelism == kdf.parallelism
        assert uow.entered
        assert not uow.committed

    async def test_the_user_is_looked_up_by_the_index_of_the_lookup_value(
        self,
        use_case: GetLoginOptions,
        username_indexer: FakeUsernameIndexer,
        existing_user: User,
    ) -> None:
        """ADR-009: the index is the only value a user is searched by."""
        response = await use_case(GetLoginOptionsQueryDTO(username_hash=USERNAME_HASH))

        assert response.salt == existing_user.salt.value
        assert username_indexer.calls == [UsernameHash(USERNAME_HASH)]

    async def test_an_unknown_user_gets_a_decoy_salt_and_the_default_kdf_parameters(
        self,
        use_case: GetLoginOptions,
        uow: FakeUnitOfWork,
        salt_generator: FakeFallbackSaltGenerator,
    ) -> None:
        dto = GetLoginOptionsQueryDTO(username_hash=USERNAME_HASH)

        response = await use_case(dto)
        assert response.salt == salt_generator.SALT.value
        # The decoy salt keeps being derived from the lookup value, not the index.
        assert salt_generator.calls == [UsernameHash(USERNAME_HASH)]
        assert response.kdf_memory_kb == DEFAULT_KDF_CONFIGURATION.memory_kb
        assert response.kdf_iterations == DEFAULT_KDF_CONFIGURATION.iterations
        assert response.kdf_parallelism == DEFAULT_KDF_CONFIGURATION.parallelism
        assert not uow.committed

    async def test_a_stored_index_sent_as_the_lookup_value_finds_nobody(
        self,
        use_case: GetLoginOptions,
        salt_generator: FakeFallbackSaltGenerator,
        existing_user: User,
    ) -> None:
        """The lookup must query the index, never the value sent by the client."""
        response = await use_case(
            GetLoginOptionsQueryDTO(username_hash=existing_user.username_index.value)
        )

        assert response.salt == salt_generator.SALT.value

    async def test_a_malformed_username_hash_is_rejected_before_looking_up_the_user(
        self, use_case: GetLoginOptions, uow: FakeUnitOfWork
    ) -> None:
        with pytest.raises(UsernameHashValidationError):
            await use_case(GetLoginOptionsQueryDTO(username_hash="a"))

        assert not uow.entered
