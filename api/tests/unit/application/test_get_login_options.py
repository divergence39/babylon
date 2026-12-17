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

LOOKUP_VALUE = "MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8="


class TestGetLoginOptions:
    @pytest.mark.asyncio
    async def test_get_login_options_user_exists(
        self, uow, salt_generator, username_indexer, user_factory
    ):
        valid_base64_salt = "UkVBTF9TQUxUX1ZBTFVFXzEyM19SRUFMX1NBTFRfMTI="
        existing_user = user_factory(
            LOOKUP_VALUE, salt=valid_base64_salt, kdf_mem=100000
        )
        await uow.users.add(existing_user)

        use_case = GetLoginOptions(uow, salt_generator, username_indexer)
        dto = GetLoginOptionsQueryDTO(username_hash=LOOKUP_VALUE)

        response = await use_case(dto)
        assert isinstance(response, GetLoginOptionsResponseDTO)
        assert response.salt == valid_base64_salt
        assert response.kdf_memory_kb == 100000
        assert response.kdf_iterations == 3
        assert response.kdf_parallelism == 4
        assert salt_generator.calls == []
        assert username_indexer.calls == [UsernameHash(LOOKUP_VALUE)]
        assert not uow.committed

    @pytest.mark.asyncio
    async def test_get_login_options_user_does_not_exist(
        self, uow, salt_generator, username_indexer
    ):
        use_case = GetLoginOptions(uow, salt_generator, username_indexer)

        dto = GetLoginOptionsQueryDTO(username_hash=LOOKUP_VALUE)

        response = await use_case(dto)
        assert isinstance(response, GetLoginOptionsResponseDTO)
        assert response.salt == salt_generator.SALT.value
        # The decoy salt keeps being derived from the lookup value, not the index.
        assert salt_generator.calls == [UsernameHash(LOOKUP_VALUE)]
        assert response.kdf_memory_kb == DEFAULT_KDF_CONFIGURATION.memory_kb
        assert response.kdf_iterations == DEFAULT_KDF_CONFIGURATION.iterations
        assert response.kdf_parallelism == DEFAULT_KDF_CONFIGURATION.parallelism
        assert not uow.committed
        assert uow.rolled_back

    @pytest.mark.asyncio
    async def test_user_stored_under_the_raw_lookup_value_is_not_found(
        self,
        uow,
        salt_generator,
        username_indexer,
        verifier_deriver,
        authentication_key,
    ):
        """The lookup must query the index, never the value sent by the client."""
        user_keyed_by_lookup_value = User(
            id=UserId(uuid.uuid7()),
            version=AggregateVersion(1),
            username_index=UsernameIndex(LOOKUP_VALUE),
            salt=MasterPasswordSalt(base64.b64encode(b"B" * 32).decode()),
            authentication_verifier=verifier_deriver.derive_verifier(
                AuthenticationKey(authentication_key)
            ),
            kdf_configuration=KdfConfiguration("argon2id", 100000, 3, 4),
        )
        await uow.users.add(user_keyed_by_lookup_value)

        use_case = GetLoginOptions(uow, salt_generator, username_indexer)

        response = await use_case(GetLoginOptionsQueryDTO(username_hash=LOOKUP_VALUE))

        assert response.salt == salt_generator.SALT.value

    @pytest.mark.asyncio
    async def test_invalid_lookup_value_is_rejected_before_indexing(
        self, uow, salt_generator, username_indexer
    ):
        use_case = GetLoginOptions(uow, salt_generator, username_indexer)

        with pytest.raises(UsernameHashValidationError):
            await use_case(GetLoginOptionsQueryDTO(username_hash="a"))

        assert username_indexer.calls == []
