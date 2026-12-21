"""AuthenticateUser Use Case."""

from dataclasses import dataclass, field

from babylon.auth.application.ports import (
    IAuthenticationVerifierDeriver,
    IClock,
    ISessionTokenService,
    IUsernameIndexer,
)
from babylon.auth.domain.entities import Session
from babylon.auth.domain.exceptions import InvalidCredentialsError
from babylon.auth.domain.ports import IUnitOfWork
from babylon.auth.domain.value_objects import AuthenticationKey, UsernameHash


@dataclass(frozen=True)
class AuthenticateUserCommandDTO:
    """Input Data Transfer Object for authenticating a user."""

    username_hash: str = field(repr=False)
    authentication_key: str = field(repr=False)


@dataclass(frozen=True)
class AuthenticateUserResponseDTO:
    """Output Data Transfer Object for authenticating a user."""

    session_token: str = field(repr=False)


class AuthenticateUser:
    """Use case for authenticating a user."""

    def __init__(
        self,
        uow: IUnitOfWork,
        verifier_deriver: IAuthenticationVerifierDeriver,
        username_indexer: IUsernameIndexer,
        session_tokens: ISessionTokenService,
        clock: IClock,
    ):
        self._uow = uow
        self._verifier_deriver = verifier_deriver
        self._username_indexer = username_indexer
        self._session_tokens = session_tokens
        self._clock = clock

    async def __call__(
        self, dto: AuthenticateUserCommandDTO
    ) -> AuthenticateUserResponseDTO:
        """Authenticate a user and open a session for them."""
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
            user = await uow.users.find_by_username_index_for_update(username_index)

            if user is None or user.authentication_verifier != provided_verifier:
                raise InvalidCredentialsError()

            now = self._clock.now()
            # Expired sessions are found through the domain rule rather than a
            # SQL copy of it, and go in the same transaction as the new session:
            # a failed login deletes nothing, and no separate cleanup can fail.
            # The deletion applies only to a session unchanged since it was read:
            # one that a request of another device just used is not lost.
            for session in await uow.sessions.find_all_of_user(user.id):
                if session.is_expired(now):
                    await uow.sessions.delete_if_unchanged(session)

            token = self._session_tokens.generate_token()
            await uow.sessions.add(
                Session.open(
                    token_hash=self._session_tokens.hash_token(token),
                    user_id=user.id,
                    now=now,
                )
            )
            await uow.commit()

            return AuthenticateUserResponseDTO(session_token=token.value)
