"""AuthenticateUser Use Case."""

from dataclasses import dataclass, field
from uuid import UUID

from babylon.auth.application.ports import (
    IAuthenticationVerifierDeriver,
    IUsernameIndexer,
)
from babylon.auth.domain.exceptions import InvalidCredentialsError
from babylon.auth.domain.ports import IUnitOfWork
from babylon.auth.domain.value_objects import AuthenticationKey, UsernameHash


@dataclass(frozen=True)
class AuthenticateUserQueryDTO:
    """Input Data Transfer Object for authenticating a user."""

    username_hash: str = field(repr=False)
    authentication_key: str = field(repr=False)


@dataclass(frozen=True)
class AuthenticateUserResponseDTO:
    """Output Data Transfer Object for authenticating a user."""

    user_id: UUID


class AuthenticateUser:
    """Use case for authenticating a user."""

    def __init__(
        self,
        uow: IUnitOfWork,
        verifier_deriver: IAuthenticationVerifierDeriver,
        username_indexer: IUsernameIndexer,
    ):
        self._uow = uow
        self._verifier_deriver = verifier_deriver
        self._username_indexer = username_indexer

    async def __call__(
        self, dto: AuthenticateUserQueryDTO
    ) -> AuthenticateUserResponseDTO:
        """Authenticate a user based on provided credentials."""
        # Every value object that can reject client input is built before the
        # lookup: a validation error raised afterwards would reveal that the
        # username exists. The verifier and the index are derived before the lookup
        # too, so an unknown username does not skip that work.
        username_hash = UsernameHash(dto.username_hash)
        provided_verifier = self._verifier_deriver.derive_verifier(
            AuthenticationKey(dto.authentication_key)
        )
        username_index = self._username_indexer.compute_index(username_hash)

        async with self._uow as uow:
            user = await uow.users.find_by_username_index(username_index)

            if user is None or user.authentication_verifier != provided_verifier:
                raise InvalidCredentialsError()

            return AuthenticateUserResponseDTO(user_id=user.id.value)
