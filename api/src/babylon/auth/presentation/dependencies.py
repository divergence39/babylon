"""Dependency injection for the auth module."""

from typing import Annotated

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from babylon.auth.application.authenticate import AuthenticateUser
from babylon.auth.application.authenticate_session import (
    AuthenticatedSessionDTO,
    AuthenticateSession,
    AuthenticateSessionQueryDTO,
)
from babylon.auth.application.delete_expired_sessions import DeleteExpiredSessions
from babylon.auth.application.get_login_options import GetLoginOptions
from babylon.auth.application.register import RegisterUser
from babylon.auth.application.revoke_session import RevokeSession
from babylon.auth.application.rotate_credentials import RotateCredentials
from babylon.auth.infrastructure.crypto.hmac_authentication_verifier_deriver import (
    HmacAuthenticationVerifierDeriver,
)
from babylon.auth.infrastructure.crypto.hmac_fallback_salt_generator import (
    HmacFallbackSaltGenerator,
)
from babylon.auth.infrastructure.crypto.hmac_username_indexer import (
    HmacUsernameIndexer,
)
from babylon.auth.infrastructure.crypto.sha256_session_token_service import (
    Sha256SessionTokenService,
)
from babylon.auth.infrastructure.database.uow import SqlAlchemyUnitOfWork
from babylon.auth.infrastructure.system_clock import SystemClock
from babylon.shared.infrastructure.config import Settings

# auto_error is off so that a missing header, an empty value and a scheme other
# than Bearer all reach the use case as "no token" and get the same 401 as any
# other invalid session. The scheme check is case-insensitive (RFC 9110 section
# 11.1).
_bearer = HTTPBearer(auto_error=False)


def get_fallback_salt_generator(request: Request) -> HmacFallbackSaltGenerator:
    """Dependency injection for the HmacFallbackSaltGenerator."""
    settings: Settings = request.app.state.settings
    return HmacFallbackSaltGenerator(
        key=settings.fallback_salt_key.get_secret_value().encode()
    )


def get_authentication_verifier_deriver(
    request: Request,
) -> HmacAuthenticationVerifierDeriver:
    """Dependency injection for the HmacAuthenticationVerifierDeriver."""
    settings: Settings = request.app.state.settings
    return HmacAuthenticationVerifierDeriver(
        pepper=settings.auth_pepper.get_secret_value().encode()
    )


def get_username_indexer(request: Request) -> HmacUsernameIndexer:
    """Dependency injection for the HmacUsernameIndexer."""
    settings: Settings = request.app.state.settings
    return HmacUsernameIndexer(
        pepper=settings.username_pepper.get_secret_value().encode()
    )


def get_session_token_service() -> Sha256SessionTokenService:
    """Dependency injection for the Sha256SessionTokenService."""
    return Sha256SessionTokenService()


def get_clock() -> SystemClock:
    """Dependency injection for the SystemClock."""
    return SystemClock()


def get_uow(request: Request) -> SqlAlchemyUnitOfWork:
    """Dependency injection for the SqlAlchemyUnitOfWork."""
    return SqlAlchemyUnitOfWork(session_factory=request.app.state.session_factory)


def get_login_options_use_case(
    uow: Annotated[SqlAlchemyUnitOfWork, Depends(get_uow)],
    salt_generator: Annotated[
        HmacFallbackSaltGenerator, Depends(get_fallback_salt_generator)
    ],
    username_indexer: Annotated[HmacUsernameIndexer, Depends(get_username_indexer)],
) -> GetLoginOptions:
    """Dependency injection for the GetLoginOptions use case."""
    return GetLoginOptions(
        uow=uow, salt_generator=salt_generator, username_indexer=username_indexer
    )


def get_authenticate_user_use_case(
    uow: Annotated[SqlAlchemyUnitOfWork, Depends(get_uow)],
    verifier_deriver: Annotated[
        HmacAuthenticationVerifierDeriver,
        Depends(get_authentication_verifier_deriver),
    ],
    username_indexer: Annotated[HmacUsernameIndexer, Depends(get_username_indexer)],
    session_tokens: Annotated[
        Sha256SessionTokenService, Depends(get_session_token_service)
    ],
    clock: Annotated[SystemClock, Depends(get_clock)],
) -> AuthenticateUser:
    """Dependency injection for the AuthenticateUser use case."""
    return AuthenticateUser(
        uow=uow,
        verifier_deriver=verifier_deriver,
        username_indexer=username_indexer,
        session_tokens=session_tokens,
        clock=clock,
    )


def get_delete_expired_sessions_use_case(
    # FastAPI caches get_uow per request, so a use case that runs after another
    # in the same request receives the same unit of work. That is safe because
    # the unit of work opens a new database session on every entry and the use
    # cases run one after the other, never concurrently.
    uow: Annotated[SqlAlchemyUnitOfWork, Depends(get_uow)],
    clock: Annotated[SystemClock, Depends(get_clock)],
) -> DeleteExpiredSessions:
    """Dependency injection for the DeleteExpiredSessions use case."""
    return DeleteExpiredSessions(uow=uow, clock=clock)


def get_authenticate_session_use_case(
    uow: Annotated[SqlAlchemyUnitOfWork, Depends(get_uow)],
    session_tokens: Annotated[
        Sha256SessionTokenService, Depends(get_session_token_service)
    ],
    clock: Annotated[SystemClock, Depends(get_clock)],
) -> AuthenticateSession:
    """Dependency injection for the AuthenticateSession use case."""
    return AuthenticateSession(uow=uow, session_tokens=session_tokens, clock=clock)


async def get_authenticated_session(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
    use_case: Annotated[
        AuthenticateSession, Depends(get_authenticate_session_use_case)
    ],
) -> AuthenticatedSessionDTO:
    """Dependency that authenticates a request by its bearer session token.

    Raises:
        InvalidSessionError: If the request carries no valid session.
    """
    return await use_case(
        AuthenticateSessionQueryDTO(
            session_token=credentials.credentials if credentials else None
        )
    )


def get_revoke_session_use_case(
    uow: Annotated[SqlAlchemyUnitOfWork, Depends(get_uow)],
) -> RevokeSession:
    """Dependency injection for the RevokeSession use case."""
    return RevokeSession(uow=uow)


def get_register_user_use_case(
    uow: Annotated[SqlAlchemyUnitOfWork, Depends(get_uow)],
    verifier_deriver: Annotated[
        HmacAuthenticationVerifierDeriver,
        Depends(get_authentication_verifier_deriver),
    ],
    username_indexer: Annotated[HmacUsernameIndexer, Depends(get_username_indexer)],
) -> RegisterUser:
    """Dependency injection for the RegisterUser use case."""
    return RegisterUser(
        uow=uow, verifier_deriver=verifier_deriver, username_indexer=username_indexer
    )


def get_rotate_credentials_use_case(
    uow: Annotated[SqlAlchemyUnitOfWork, Depends(get_uow)],
    verifier_deriver: Annotated[
        HmacAuthenticationVerifierDeriver,
        Depends(get_authentication_verifier_deriver),
    ],
) -> RotateCredentials:
    """Dependency injection for the RotateCredentials use case."""
    return RotateCredentials(uow=uow, verifier_deriver=verifier_deriver)
