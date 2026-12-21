"""Create the sessions table for opaque server-side sessions (ADR-011).

A session is identified by the SHA-256 hash of its token, so a database leak
exposes no usable token. The table has no timestamp indexes: expiry is checked
on rows found by primary key or by user, since a login loads the sessions of its
own user to delete the expired ones. The user index serves that, the revocation
of every session at credential rotation, and the removal of a user's sessions
with the user.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# Literal on purpose: a migration is an immutable snapshot and must not follow
# later changes to application constants.
_DIGEST_BASE64_LENGTH = 44

revision: str = "0004_sessions_table"
down_revision: str | None = "0003_username_blind_index"
branch_labels: Sequence[str] | None = None
depends_on: Sequence[str] | None = None


def upgrade() -> None:
    """Create the sessions table and the index used to revoke a user's sessions."""
    op.create_table(
        "sessions",
        sa.Column(
            "token_hash", sa.String(length=_DIGEST_BASE64_LENGTH), nullable=False
        ),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("token_hash", name="pk_sessions"),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name="fk_sessions_user_id_users",
            ondelete="CASCADE",
        ),
        sa.CheckConstraint(
            "last_used_at >= issued_at", name="ck_sessions_last_use_after_issue"
        ),
    )
    op.create_index("ix_sessions_user_id", "sessions", ["user_id"])


def downgrade() -> None:
    """Drop the sessions table, which ends every open session."""
    op.drop_index("ix_sessions_user_id", table_name="sessions")
    op.drop_table("sessions")
