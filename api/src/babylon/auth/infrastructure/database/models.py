"""SQLAlchemy ORM models for persisted users and sessions."""

from __future__ import annotations

from datetime import datetime
from typing import Final
from uuid import UUID

from sqlalchemy import (
    JSON,
    CheckConstraint,
    DateTime,
    FetchedValue,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    UniqueConstraint,
    Uuid,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from babylon.auth.domain.value_objects.canonical_base64 import BASE64_32_BYTES_LENGTH
from babylon.shared.infrastructure.database.base import Base

USERNAME_INDEX_CONSTRAINT: Final[str] = "uq_users_username_index"


class UserModel(Base):
    """ORM mapping for the users table."""

    __tablename__ = "users"
    __table_args__ = (
        # Also the lookup index: Postgres backs a unique constraint with a btree.
        UniqueConstraint("username_index", name=USERNAME_INDEX_CONSTRAINT),
        CheckConstraint("version > 0", name="ck_users_version_positive"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True)
    username_index: Mapped[str] = mapped_column(
        String(length=BASE64_32_BYTES_LENGTH), nullable=False
    )
    salt: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    authentication_verifier: Mapped[str] = mapped_column(
        String(length=BASE64_32_BYTES_LENGTH), nullable=False
    )
    kdf_configuration: Mapped[dict[str, int | str]] = mapped_column(
        JSON().with_variant(JSONB(), "postgresql"),
        nullable=False,
    )
    last_modification_time: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=text("clock_timestamp()"),
        server_onupdate=FetchedValue(),
    )
    version: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        server_default=text("1"),
    )


class SessionModel(Base):
    """ORM mapping for the sessions table."""

    __tablename__ = "sessions"
    __table_args__ = (
        CheckConstraint(
            "last_used_at >= issued_at", name="ck_sessions_last_use_after_issue"
        ),
        # Serves the lookup of a user's sessions at login and their revocation at
        # credential rotation.
        Index("ix_sessions_user_id", "user_id"),
    )

    token_hash: Mapped[str] = mapped_column(
        String(length=BASE64_32_BYTES_LENGTH), primary_key=True
    )
    user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
    )
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_used_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
