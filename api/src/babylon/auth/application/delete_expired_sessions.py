"""DeleteExpiredSessions Use Case."""

from babylon.auth.application.ports import IClock
from babylon.auth.domain.ports import IUnitOfWork


class DeleteExpiredSessions:
    """Use case for deleting the sessions that can no longer authenticate.

    This is housekeeping, not part of authentication (ADR-011): expired sessions
    are already refused when they are presented, so deleting them only keeps the
    table small. It runs in its own transaction so that a failure here cannot
    undo the work of the use case that triggered it.
    """

    def __init__(self, uow: IUnitOfWork, clock: IClock):
        self._uow = uow
        self._clock = clock

    async def __call__(self) -> None:
        """Delete every session past its idle timeout or absolute lifetime."""
        async with self._uow as uow:
            await uow.sessions.delete_expired(self._clock.now())
            await uow.commit()
