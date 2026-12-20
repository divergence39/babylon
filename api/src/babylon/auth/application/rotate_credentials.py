"""RotateCredentials Use Case."""

from dataclasses import dataclass, field

from babylon.auth.application.authenticate_session import AuthenticatedSessionDTO
from babylon.auth.application.exceptions import UserNotFoundError
from babylon.auth.application.ports import IAuthenticationVerifierDeriver
from babylon.auth.domain.ports import IUnitOfWork
from babylon.auth.domain.value_objects import (
    AuthenticationKey,
    KdfConfiguration,
    MasterPasswordSalt,
    UserId,
)


@dataclass(frozen=True)
class RotateCredentialsCommandDTO:
    """Input Data Transfer Object for rotating user credentials."""

    current_authentication_key: str = field(repr=False)
    new_salt: str
    new_authentication_key: str = field(repr=False)
    new_kdf_memory_kb: int
    new_kdf_iterations: int
    new_kdf_parallelism: int


class RotateCredentials:
    """Use case for rotating user credentials.

    Every session of the user is revoked with the rotation, the one that
    requested it included (cryptographic specification, section 7).
    """

    def __init__(
        self, uow: IUnitOfWork, verifier_deriver: IAuthenticationVerifierDeriver
    ):
        self._uow = uow
        self._verifier_deriver = verifier_deriver

    async def __call__(
        self, session: AuthenticatedSessionDTO, dto: RotateCredentialsCommandDTO
    ) -> None:
        """Rotate the credentials of the user that owns the session.

        Args:
            session: The authenticated session of the caller, as resolved by
                `AuthenticateSession`. Its user is the one whose credentials
                rotate.
            dto: The client's new credentials and the current authentication key.
        """
        # Every value object that can reject client input is built before the
        # lookup, so that the work does not depend on what the store holds. The
        # user id is trusted here: it comes from the session, not from the client.
        user_id = UserId(session.user_id)
        current_key = AuthenticationKey(dto.current_authentication_key)
        new_salt = MasterPasswordSalt(dto.new_salt)
        new_key = AuthenticationKey(dto.new_authentication_key)
        new_kdf = KdfConfiguration(
            algorithm="argon2id",
            memory_kb=dto.new_kdf_memory_kb,
            iterations=dto.new_kdf_iterations,
            parallelism=dto.new_kdf_parallelism,
        )

        current_verifier = self._verifier_deriver.derive_verifier(current_key)
        new_verifier = self._verifier_deriver.derive_verifier(new_key)

        async with self._uow as uow:
            user = await uow.users.find_by_id(user_id)

            if user is None:
                raise UserNotFoundError(str(session.user_id))

            user.rotate_credentials(current_verifier, new_salt, new_verifier, new_kdf)

            await uow.users.update(user)
            # Revoked in the same transaction as the update: a failed rotation
            # (wrong current key, version conflict) raises before this point and
            # keeps every session. A committed one leaves no old session alive
            # because of two things together: this single transaction, and the
            # share lock that a login holds on the user row until it commits (see
            # IUserRepository.find_by_username_index_for_login), which makes the
            # update above wait for any login in flight, so that this deletion
            # also sees the session that login opened.
            await uow.sessions.delete_all_of_user(user_id)
            await uow.commit()
