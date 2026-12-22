"""Helpers that store what a test needs and read back what the API stored.

Each one that stores uses a unit of work of its own.
"""

from datetime import datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from babylon.auth.domain.entities import Session, User
from babylon.auth.domain.value_objects import SessionToken
from babylon.auth.infrastructure.crypto.sha256_session_token_service import (
    Sha256SessionTokenService,
)
from babylon.auth.infrastructure.database.models import SessionModel, UserModel
from babylon.auth.infrastructure.database.uow import SqlAlchemyUnitOfWork

from .factories import SessionFactory, compute_test_username_index


async def store_user(uow: SqlAlchemyUnitOfWork, user: User) -> None:
    async with uow:
        await uow.users.add(user)
        await uow.commit()


async def store_sessions(uow: SqlAlchemyUnitOfWork, *sessions: Session) -> None:
    async with uow:
        for session in sessions:
            await uow.sessions.add(session)
        await uow.commit()


async def store_session_with_token(
    uow: SqlAlchemyUnitOfWork,
    user: User,
    *,
    issued_at: datetime,
    last_used_at: datetime | None = None,
) -> tuple[SessionToken, Session]:
    """Store a session of the user and return it with the token that opens it."""
    service = Sha256SessionTokenService()
    token = service.generate_token()
    session = SessionFactory.build(
        user_id=user.id,
        token_hash=service.hash_token(token),
        issued_at=issued_at,
        last_used_at=last_used_at,
    )
    await store_sessions(uow, session)
    return token, session


async def read_stored_verifier(db_session: AsyncSession, lookup_value: str) -> str:
    """Read the verifier column as a database dump would expose it."""
    result = await db_session.execute(
        select(UserModel.authentication_verifier).where(
            UserModel.username_index == compute_test_username_index(lookup_value).value
        )
    )
    return result.scalar_one()


async def read_stored_token_hashes(db_session: AsyncSession) -> set[str]:
    result = await db_session.scalars(select(SessionModel.token_hash))
    return set(result)


def hash_of(token: str) -> str:
    return Sha256SessionTokenService().hash_token(SessionToken(token)).value
