"""RevokeSession Use Case."""

from dataclasses import dataclass, field

from babylon.auth.domain.ports import IUnitOfWork
from babylon.auth.domain.value_objects import SessionTokenHash


@dataclass(frozen=True)
class RevokeSessionCommandDTO:
    """Input Data Transfer Object for revoking a session.

    Attributes:
        session_token_hash: The identity of the session to revoke. It comes from
            the authenticated session, never from the client's request.
    """

    session_token_hash: str = field(repr=False)


class RevokeSession:
    """Use case for revoking a single session, that is, logging out (ADR-011)."""

    def __init__(self, uow: IUnitOfWork):
        self._uow = uow

    async def __call__(self, dto: RevokeSessionCommandDTO) -> None:
        """Revoke the given session.

        Only that session is revoked (ADR-011 F1): the other sessions of the user
        stay valid. The caller has already authenticated the session, so a
        session that is already gone is not an error.

        Args:
            dto: The identity of the session to revoke.
        """
        token_hash = SessionTokenHash(dto.session_token_hash)

        async with self._uow as uow:
            await uow.sessions.delete(token_hash)
            await uow.commit()
