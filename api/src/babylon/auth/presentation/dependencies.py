"""Dependency injection for the auth module."""

from typing import Annotated

from fastapi import Depends, Request

from babylon.auth.application.authenticate import AuthenticateUser
from babylon.auth.application.get_login_options import GetLoginOptions
from babylon.auth.application.register import RegisterUser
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
from babylon.auth.infrastructure.database.uow import SqlAlchemyUnitOfWork
from babylon.shared.infrastructure.config import Settings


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
) -> AuthenticateUser:
    """Dependency injection for the AuthenticateUser use case."""
    return AuthenticateUser(
        uow=uow, verifier_deriver=verifier_deriver, username_indexer=username_indexer
    )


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
