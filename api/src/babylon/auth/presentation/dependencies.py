"""Dependency injection for the auth module."""

from typing import Annotated

from fastapi import Depends, Request

from babylon.auth.application.authenticate import AuthenticateUser
from babylon.auth.application.get_login_options import GetLoginOptions
from babylon.auth.application.register import RegisterUser
from babylon.auth.application.rotate_credentials import RotateCredentials
from babylon.auth.infrastructure.crypto.salt_generator import FakeSaltGenerator
from babylon.auth.infrastructure.database.uow import SqlAlchemyUnitOfWork


def get_salt_generator() -> FakeSaltGenerator:
    """Dependency injection for the FakeSaltGenerator."""
    return FakeSaltGenerator()


def get_uow(request: Request) -> SqlAlchemyUnitOfWork:
    """Dependency injection for the SqlAlchemyUnitOfWork."""
    return SqlAlchemyUnitOfWork(session_factory=request.app.state.session_factory)


def get_login_options_use_case(
    uow: Annotated[SqlAlchemyUnitOfWork, Depends(get_uow)],
    salt_generator: Annotated[FakeSaltGenerator, Depends(get_salt_generator)],
) -> GetLoginOptions:
    """Dependency injection for the GetLoginOptions use case."""
    return GetLoginOptions(uow=uow, salt_generator=salt_generator)


def get_authenticate_user_use_case(
    uow: Annotated[SqlAlchemyUnitOfWork, Depends(get_uow)],
) -> AuthenticateUser:
    """Dependency injection for the AuthenticateUser use case."""
    return AuthenticateUser(uow=uow)


def get_register_user_use_case(
    uow: Annotated[SqlAlchemyUnitOfWork, Depends(get_uow)],
) -> RegisterUser:
    """Dependency injection for the RegisterUser use case."""
    return RegisterUser(uow=uow)


def get_rotate_credentials_use_case(
    uow: Annotated[SqlAlchemyUnitOfWork, Depends(get_uow)],
) -> RotateCredentials:
    """Dependency injection for the RotateCredentials use case."""
    return RotateCredentials(uow=uow)
