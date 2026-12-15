"""Replace the client auth hash with a peppered authentication verifier.

ADR-010: the server stores HMAC-SHA256(auth_pepper, Authentication Key) instead
of the Argon2id PHC string sent by the client. A stored PHC string cannot be
converted into a verifier, and Babylon is a PoC with no production data, so
every user row is deleted: the database is reset in both directions. A deployed
system would instead accept both formats and upgrade each user at next login.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# Literal on purpose: a migration is an immutable snapshot and must not follow
# later changes to application constants.
_VERIFIER_COLUMN_LENGTH = 44

revision: str = "0002_authentication_verifier"
down_revision: str | None = "0001_create_users_table"
branch_labels: Sequence[str] | None = None
depends_on: Sequence[str] | None = None


def upgrade() -> None:
    """Reset the users and replace server_auth_hash with authentication_verifier."""
    op.execute("DELETE FROM users")
    op.drop_column("users", "server_auth_hash")
    op.add_column(
        "users",
        sa.Column(
            "authentication_verifier",
            sa.String(length=_VERIFIER_COLUMN_LENGTH),
            nullable=False,
        ),
    )


def downgrade() -> None:
    """Reset the users and restore the server_auth_hash column."""
    op.execute("DELETE FROM users")
    op.drop_column("users", "authentication_verifier")
    op.add_column(
        "users",
        sa.Column("server_auth_hash", sa.String(), nullable=False),
    )
