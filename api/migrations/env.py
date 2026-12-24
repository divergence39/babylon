"""Alembic environment configuration for online and offline migrations."""

import asyncio
import os
from logging.config import fileConfig

from alembic import context
from sqlalchemy import pool
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio.engine import async_engine_from_config

from babylon.auth.infrastructure.database.models import UserModel


class MissingDatabaseUrlError(ValueError):
    """Raised when DATABASE_URL is not configured in the environment."""

    def __init__(self) -> None:
        super().__init__("DATABASE_URL environment variable is missing.")


config = context.config

if config.config_file_name is not None:
    # Do not silence application loggers created before migrations run in-process.
    fileConfig(config.config_file_name, disable_existing_loggers=False)

db_url = config.get_main_option("sqlalchemy.url")

if not db_url:
    db_url = os.environ.get("DATABASE_URL")

if not db_url:
    raise MissingDatabaseUrlError

config.set_main_option("sqlalchemy.url", db_url)

# Read from a model, not from Base: a table is in the metadata only once the module
# that defines it is imported.
target_metadata = UserModel.metadata


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode.

    This configures the context with just a URL
    and not an Engine, though an Engine is acceptable
    here as well.  By skipping the Engine creation
    we don't even need a DBAPI to be available.

    Calls to context.execute() here emit the given string to the
    script output.

    """
    url = config.get_main_option("sqlalchemy.url")
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
    )

    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection: Connection) -> None:
    """Run migrations using a live SQLAlchemy connection."""
    context.configure(connection=connection, target_metadata=target_metadata)

    with context.begin_transaction():
        context.run_migrations()


async def run_async_migrations() -> None:
    """Create the async engine and run migrations with a bound connection.

    Alembic uses this path during online migrations.
    """
    connectable = async_engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )

    async with connectable.connect() as connection:
        await connection.run_sync(do_run_migrations)

    await connectable.dispose()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode."""
    asyncio.run(run_async_migrations())


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
