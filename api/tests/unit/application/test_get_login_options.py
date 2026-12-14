import pytest

from babylon.auth.application.get_login_options import (
    GetLoginOptions,
    GetLoginOptionsQueryDTO,
    GetLoginOptionsResponseDTO,
)
from babylon.auth.domain.value_objects import (
    DEFAULT_KDF_CONFIGURATION,
    UsernameHash,
)


class TestGetLoginOptions:
    @pytest.mark.asyncio
    async def test_get_login_options_user_exists(
        self, uow, salt_generator, user_factory
    ):
        valid_base64_salt = "UkVBTF9TQUxUX1ZBTFVFXzEyM19SRUFMX1NBTFRfMTI="
        existing_username_hash = "MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8="
        existing_user = user_factory(
            existing_username_hash, salt=valid_base64_salt, kdf_mem=100000
        )
        await uow.users.add(existing_user)

        use_case = GetLoginOptions(uow, salt_generator)
        dto = GetLoginOptionsQueryDTO(username_hash=existing_username_hash)

        response = await use_case(dto)
        assert isinstance(response, GetLoginOptionsResponseDTO)
        assert response.salt == valid_base64_salt
        assert response.kdf_memory_kb == 100000
        assert response.kdf_iterations == 3
        assert response.kdf_parallelism == 4
        assert salt_generator.calls == []
        assert not uow.committed

    @pytest.mark.asyncio
    async def test_get_login_options_user_does_not_exist(self, uow, salt_generator):
        use_case = GetLoginOptions(uow, salt_generator)
        username_hash = "MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8="

        dto = GetLoginOptionsQueryDTO(username_hash=username_hash)

        response = await use_case(dto)
        assert isinstance(response, GetLoginOptionsResponseDTO)
        assert response.salt == salt_generator.SALT.value
        assert salt_generator.calls == [UsernameHash(username_hash)]
        assert response.kdf_memory_kb == DEFAULT_KDF_CONFIGURATION.memory_kb
        assert response.kdf_iterations == DEFAULT_KDF_CONFIGURATION.iterations
        assert response.kdf_parallelism == DEFAULT_KDF_CONFIGURATION.parallelism
        assert not uow.committed
        assert uow.rolled_back
