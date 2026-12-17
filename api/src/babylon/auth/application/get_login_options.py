"""GetLoginOptions Use Case."""

from dataclasses import dataclass, field

from babylon.auth.application.ports import IFallbackSaltGenerator, IUsernameIndexer
from babylon.auth.domain.ports import IUnitOfWork
from babylon.auth.domain.value_objects import DEFAULT_KDF_CONFIGURATION, UsernameHash


@dataclass(frozen=True)
class GetLoginOptionsQueryDTO:
    """Input Data Transfer Object for retrieving login options."""

    username_hash: str = field(repr=False)


@dataclass(frozen=True)
class GetLoginOptionsResponseDTO:
    """Output Data Transfer Object for retrieving login options."""

    salt: str
    kdf_memory_kb: int
    kdf_iterations: int
    kdf_parallelism: int


class GetLoginOptions:
    """Use case for retrieving login options for a given username."""

    def __init__(
        self,
        uow: IUnitOfWork,
        salt_generator: IFallbackSaltGenerator,
        username_indexer: IUsernameIndexer,
    ):
        self._uow = uow
        self._salt_generator = salt_generator
        self._username_indexer = username_indexer

    async def __call__(
        self, dto: GetLoginOptionsQueryDTO
    ) -> GetLoginOptionsResponseDTO:
        """Retrieve login options for a given username."""
        username_hash = UsernameHash(dto.username_hash)
        username_index = self._username_indexer.compute_index(username_hash)

        async with self._uow as uow:
            user = await uow.users.find_by_username_index(username_index)

            if user:
                return GetLoginOptionsResponseDTO(
                    salt=user.salt.value,
                    kdf_memory_kb=user.kdf_configuration.memory_kb,
                    kdf_iterations=user.kdf_configuration.iterations,
                    kdf_parallelism=user.kdf_configuration.parallelism,
                )

            # Security requirement: Prevent user enumeration
            fallback_salt = self._salt_generator.generate_fallback_salt(username_hash)
            return GetLoginOptionsResponseDTO(
                salt=fallback_salt.value,
                kdf_memory_kb=DEFAULT_KDF_CONFIGURATION.memory_kb,
                kdf_iterations=DEFAULT_KDF_CONFIGURATION.iterations,
                kdf_parallelism=DEFAULT_KDF_CONFIGURATION.parallelism,
            )
