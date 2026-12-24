"""Helpers for what the database holds: store it, read it back and corrupt it.

The ones that store commit the unit of work they are given, and the ones that corrupt
commit the session.
"""

from datetime import datetime

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from babylon.auth.domain.entities import Session, User
from babylon.auth.domain.value_objects import SessionToken, UserId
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


async def overwrite_stored_kdf_parameter(
    db_session: AsyncSession, user_id: UserId, parameter: str, json_value: str
) -> None:
    """Store a raw JSON value as one KDF parameter of a user."""
    await db_session.execute(
        text(
            "UPDATE users SET kdf_configuration = "
            "jsonb_set(kdf_configuration, ARRAY[:parameter], "
            "CAST(:json_value AS jsonb)) "
            "WHERE id = :id"
        ),
        {"id": user_id.value, "parameter": parameter, "json_value": json_value},
    )
    await db_session.commit()


async def overwrite_stored_kdf_configuration(
    db_session: AsyncSession, user_id: UserId, json_value: str
) -> None:
    """Store a raw JSON value as the whole KDF configuration of a user."""
    await db_session.execute(
        text(
            "UPDATE users SET kdf_configuration = CAST(:json_value AS jsonb) "
            "WHERE id = :id"
        ),
        {"id": user_id.value, "json_value": json_value},
    )
    await db_session.commit()


async def corrupt_user_record(db_session: AsyncSession, user_id: UserId) -> None:
    """Make one stored user violate the domain KDF rules."""
    await overwrite_stored_kdf_parameter(db_session, user_id, "memory_kb", "1024")


async def corrupt_stored_sessions(db_session: AsyncSession) -> None:
    """Make every stored session violate the domain rules."""
    # The check constraint is the only thing keeping such a row out; the
    # connection's transaction is rolled back at the end of the test.
    await db_session.execute(
        text("ALTER TABLE sessions DROP CONSTRAINT ck_sessions_last_use_after_issue")
    )
    await db_session.execute(
        text("UPDATE sessions SET last_used_at = issued_at - interval '1 hour'")
    )
    await db_session.commit()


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
