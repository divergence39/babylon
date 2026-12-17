"""RegisterUser Use Case."""

from dataclasses import dataclass, field
from uuid import UUID, uuid7

from babylon.auth.application.ports import (
    IAuthenticationVerifierDeriver,
    IUsernameIndexer,
)
from babylon.auth.domain.entities import User
from babylon.auth.domain.ports import IUnitOfWork
from babylon.auth.domain.value_objects import (
    AggregateVersion,
    AuthenticationKey,
    KdfConfiguration,
    MasterPasswordSalt,
    UserId,
    UsernameHash,
)


@dataclass(frozen=True)
class RegisterUserCommandDTO:
    """Input Data Transfer Object for registering a new user."""

    username_hash: str = field(repr=False)
    authentication_key: str = field(repr=False)
    salt: str
    kdf_memory_kb: int
    kdf_iterations: int
    kdf_parallelism: int


@dataclass(frozen=True)
class RegisterUserResponseDTO:
    """Output Data Transfer Object for registering a new user."""

    user_id: UUID


class RegisterUser:
    """Use case for registering a new user."""

    def __init__(
        self,
        uow: IUnitOfWork,
        verifier_deriver: IAuthenticationVerifierDeriver,
        username_indexer: IUsernameIndexer,
    ):
        self._uow = uow
        self._verifier_deriver = verifier_deriver
        self._username_indexer = username_indexer

    async def __call__(self, dto: RegisterUserCommandDTO) -> RegisterUserResponseDTO:
        """Register a new user based on provided information."""
        username_hash = UsernameHash(dto.username_hash)
        user = User(
            id=UserId(uuid7()),
            version=AggregateVersion(1),
            username_index=self._username_indexer.compute_index(username_hash),
            salt=MasterPasswordSalt(dto.salt),
            authentication_verifier=self._verifier_deriver.derive_verifier(
                AuthenticationKey(dto.authentication_key)
            ),
            kdf_configuration=KdfConfiguration(
                algorithm="argon2id",
                memory_kb=dto.kdf_memory_kb,
                iterations=dto.kdf_iterations,
                parallelism=dto.kdf_parallelism,
            ),
        )

        async with self._uow as uow:
            await uow.users.add(user)
            await uow.commit()

        return RegisterUserResponseDTO(user_id=user.id.value)
