"""AuthenticateSession Use Case."""

from dataclasses import dataclass, field
from uuid import UUID

from babylon.auth.application.ports import IClock, ISessionTokenService
from babylon.auth.domain.exceptions import (
    InvalidSessionError,
    SessionTokenValidationError,
)
from babylon.auth.domain.ports import IUnitOfWork
from babylon.auth.domain.value_objects import SessionToken


@dataclass(frozen=True)
class AuthenticateSessionQueryDTO:
    """Input Data Transfer Object for authenticating a request by its session.

    Attributes:
        session_token: The bearer token the client presented, or None if the
            request carried none.
    """

    session_token: str | None = field(repr=False)


@dataclass(frozen=True)
class AuthenticatedSessionDTO:
    """Output Data Transfer Object for an authenticated session.

    Attributes:
        user_id: The user the session belongs to.
        session_token_hash: The identity of the session, for operations that act
            on the session itself, such as logout.
    """

    user_id: UUID
    session_token_hash: str = field(repr=False)


class AuthenticateSession:
    """Use case for resolving a presented session token to its user (ADR-011)."""

    def __init__(
        self, uow: IUnitOfWork, session_tokens: ISessionTokenService, clock: IClock
    ):
        self._uow = uow
        self._session_tokens = session_tokens
        self._clock = clock

    async def __call__(
        self, dto: AuthenticateSessionQueryDTO
    ) -> AuthenticatedSessionDTO:
        """Authenticate a request by its session token.

        Records the use of the session when the recording interval has passed,
        which postpones its idle timeout.

        Args:
            dto: The token the client presented, if any.

        Returns:
            The user and the session identity.

        Raises:
            InvalidSessionError: If the token is missing, malformed, unknown,
                expired or revoked. One error covers every cause so that a
                caller cannot probe the session store.
        """
        token = _parse_token(dto.session_token)
        # Read once, so that expiry and use recording judge the same instant.
        now = self._clock.now()
        token_hash = self._session_tokens.hash_token(token)

        async with self._uow as uow:
            session = await uow.sessions.find_by_token_hash(token_hash)

            if session is None or session.is_expired(now):
                raise InvalidSessionError()

            # Recording every use would write on every request, so a use is
            # recorded at most once per interval; otherwise nothing is committed.
            if session.is_use_recording_due(now):
                session.record_use(now)
                await uow.sessions.record_use(session)
                await uow.commit()

            return AuthenticatedSessionDTO(
                user_id=session.user_id.value,
                session_token_hash=session.token_hash.value,
            )


def _parse_token(raw_token: str | None) -> SessionToken:
    if raw_token is None:
        raise InvalidSessionError()
    try:
        return SessionToken(raw_token)
    except SessionTokenValidationError:
        # A malformed token must fail like an unknown one (a 401, not a 422):
        # a different answer would reveal what a valid token looks like. `from
        # None` also keeps the validation error out of the traceback.
        raise InvalidSessionError() from None
