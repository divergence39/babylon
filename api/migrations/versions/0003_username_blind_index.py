"""Replace the unkeyed username hash with a keyed blind index (ADR-009).

The stored ``username`` values are unkeyed hashes sent by the client and cannot be
turned into the new index without the original usernames. As ADR-009 states,
Babylon is a PoC with no production data, so this migration deletes every user
instead of migrating them. A deployed system would re-index each user at its next
login instead. The downgrade deletes every user for the same reason.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

# Literal on purpose: a migration is an immutable snapshot and must not follow
# later changes to application constants.
_DIGEST_BASE64_LENGTH = 44

revision: str = "0003_username_blind_index"
down_revision: str | None = "0002_authentication_verifier"
branch_labels: Sequence[str] | None = None
depends_on: Sequence[str] | None = None


def upgrade() -> None:
    """Reset the users and key them by the username blind index."""
    op.execute("DELETE FROM users")
    op.drop_constraint("uq_users_username", "users", type_="unique")
    op.drop_column("users", "username")
    op.add_column(
        "users",
        sa.Column(
            "username_index",
            sa.String(length=_DIGEST_BASE64_LENGTH),
            nullable=False,
        ),
    )
    # The unique constraint also serves the lookups: Postgres backs it with a btree.
    op.create_unique_constraint("uq_users_username_index", "users", ["username_index"])


def downgrade() -> None:
    """Reset the users and key them by the unkeyed username hash again."""
    op.execute("DELETE FROM users")
    op.drop_constraint("uq_users_username_index", "users", type_="unique")
    op.drop_column("users", "username_index")
    op.add_column(
        "users",
        sa.Column("username", sa.String(length=_DIGEST_BASE64_LENGTH), nullable=False),
    )
    op.create_unique_constraint("uq_users_username", "users", ["username"])
