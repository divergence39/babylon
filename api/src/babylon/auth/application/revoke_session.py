"""RevokeSession Use Case."""

from babylon.auth.application.authenticate_session import AuthenticatedSessionDTO
from babylon.auth.domain.ports import IUnitOfWork
from babylon.auth.domain.value_objects import SessionTokenHash


class RevokeSession:
    """Use case for revoking a single session, that is, logging out (ADR-011)."""

    def __init__(self, uow: IUnitOfWork):
        self._uow = uow

    async def __call__(self, session: AuthenticatedSessionDTO) -> None:
        """Revoke the given session.

        Only that session is revoked (ADR-011 F1): the other sessions of the user
        stay valid. The session was already authenticated, so one that is
        already gone is not an error.

        Args:
            session: The authenticated session of the caller, as resolved by
                `AuthenticateSession`: the one to revoke.
        """
        token_hash = SessionTokenHash(session.session_token_hash)

        async with self._uow as uow:
            await uow.sessions.delete(token_hash)
            await uow.commit()
