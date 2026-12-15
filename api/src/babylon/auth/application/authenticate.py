"""AuthenticateUser Use Case."""

from dataclasses import dataclass, field
from uuid import UUID

from babylon.auth.application.ports import IAuthenticationVerifierDeriver
from babylon.auth.domain.exceptions import InvalidCredentialsError
from babylon.auth.domain.ports import IUnitOfWork
from babylon.auth.domain.value_objects import AuthenticationKey, UsernameHash


@dataclass(frozen=True)
class AuthenticateUserQueryDTO:
    """Input Data Transfer Object for authenticating a user."""

    username_hash: str
    authentication_key: str = field(repr=False)


@dataclass(frozen=True)
class AuthenticateUserResponseDTO:
    """Output Data Transfer Object for authenticating a user."""

    user_id: UUID


class AuthenticateUser:
    """Use case for authenticating a user."""

    def __init__(
        self, uow: IUnitOfWork, verifier_deriver: IAuthenticationVerifierDeriver
    ):
        self._uow = uow
        self._verifier_deriver = verifier_deriver

    async def __call__(
        self, dto: AuthenticateUserQueryDTO
    ) -> AuthenticateUserResponseDTO:
        """Authenticate a user based on provided credentials."""
        # Every value object that can reject client input is built before the
        # lookup: a validation error raised afterwards would reveal that the
        # username exists. The verifier is derived before the lookup too, so an
        # unknown username does not skip that work.
        username_hash = UsernameHash(dto.username_hash)
        provided_verifier = self._verifier_deriver.derive_verifier(
            AuthenticationKey(dto.authentication_key)
        )

        async with self._uow as uow:
            user = await uow.users.find_by_username_hash(username_hash)

            if user is None or user.authentication_verifier != provided_verifier:
                raise InvalidCredentialsError()

            return AuthenticateUserResponseDTO(user_id=user.id.value)
