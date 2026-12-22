import os
from collections.abc import AsyncGenerator, Awaitable, Callable, Generator
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import NullPool, text
from sqlalchemy.ext.asyncio import (
    AsyncConnection,
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from testcontainers.postgres import PostgresContainer

from babylon.auth.domain.value_objects import UserId
from babylon.auth.infrastructure.database.uow import SqlAlchemyUnitOfWork

from .factories import UserFactory

_TEST_DB_USER = os.getenv("TEST_DB_USER", "zk_admin")
_TEST_DB_PASSWORD = os.getenv("TEST_DB_PASSWORD", "local_development_password")
_TEST_DB_NAME = os.getenv("TEST_DB_NAME", "zk_vault_test")
LOCK_TIMEOUT_MILLISECONDS = "5000"
ALEMBIC_INI_PATH = Path(__file__).resolve().parents[2] / "alembic.ini"
MIGRATIONS_PATH = Path(__file__).resolve().parents[2] / "migrations"


@pytest.fixture(scope="session")
def alembic_config() -> Config:
    """Provide a preconfigured Alembic Config for test migrations."""
    config = Config(str(ALEMBIC_INI_PATH))
    config.set_main_option("script_location", str(MIGRATIONS_PATH))
    return config


@pytest.fixture(scope="session")
def test_database_url() -> Generator[str]:
    """Provide a session-scoped Postgres test database URL."""
    with (
        PostgresContainer(
            image="postgres:18-alpine",
            username=_TEST_DB_USER,
            password=_TEST_DB_PASSWORD,
            dbname=_TEST_DB_NAME,
            driver="asyncpg",
        )
        .with_env("PGDATA", "/var/lib/postgresql/data/pgdata")
        .with_kwargs(tmpfs={"/var/lib/postgresql/data": "rw"}) as postgres
    ):
        yield postgres.get_connection_url(driver="asyncpg")


@pytest.fixture(scope="session", autouse=True, name="_apply_migrations")
def apply_migrations(
    alembic_config: Config,
    test_database_url: str,
) -> None:
    """Apply and rollback migrations for the test database."""
    alembic_config.set_main_option("sqlalchemy.url", test_database_url)

    command.upgrade(alembic_config, "head")
    return


@pytest.fixture(scope="session")
async def engine(test_database_url: str) -> AsyncGenerator[AsyncEngine]:
    """Provide a session-scoped SQLAlchemy AsyncEngine for the test database."""
    test_engine = create_async_engine(
        test_database_url,
        poolclass=NullPool,
        echo=False,
    )
    yield test_engine
    await test_engine.dispose()


@pytest.fixture
async def committing_engine(test_database_url: str) -> AsyncGenerator[AsyncEngine]:
    """Provide an engine whose waits for a lock are bounded.

    An unexpected wait for a lock becomes an error after the timeout instead of a
    test that hangs. A deadlock is detected by PostgreSQL on its own, after about
    a second, and raises as well.
    """
    test_engine = create_async_engine(
        test_database_url,
        poolclass=NullPool,
        echo=False,
        connect_args={"server_settings": {"lock_timeout": LOCK_TIMEOUT_MILLISECONDS}},
    )
    yield test_engine
    await test_engine.dispose()


@pytest.fixture
def committing_session_factory(
    committing_engine: AsyncEngine,
) -> async_sessionmaker[AsyncSession]:
    """Provide sessions on their own connections, whose commits are real.

    Needed by tests that run transactions concurrently, which the fixtures bound
    to one rolled-back connection cannot do. What such a test commits must be
    removed by the test itself.
    """
    return async_sessionmaker(bind=committing_engine, expire_on_commit=False)


@pytest.fixture
async def connection(engine: AsyncEngine) -> AsyncGenerator[AsyncConnection]:
    """Provide a function-scoped SQLAlchemy AsyncConnection for the test database."""
    conn = await engine.connect()
    trans = await conn.begin()

    yield conn

    await trans.rollback()
    await conn.close()


@pytest.fixture
def session_factory(connection: AsyncConnection) -> async_sessionmaker[AsyncSession]:
    """Provide a function-scoped AsyncSession factory for the test database."""
    return async_sessionmaker(
        bind=connection,
        expire_on_commit=False,
        join_transaction_mode="create_savepoint",
    )


@pytest.fixture
def uow(session_factory: async_sessionmaker[AsyncSession]) -> SqlAlchemyUnitOfWork:
    """Provide a function-scoped SqlAlchemyUnitOfWork for the test database."""
    return SqlAlchemyUnitOfWork(session_factory=session_factory)


@pytest.fixture
async def db_session(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncGenerator[AsyncSession]:
    """Provide a function-scoped SQLAlchemy AsyncSession for the test database."""

    async with session_factory() as session:
        yield session


@pytest.fixture
def corrupt_user_record(
    overwrite_stored_kdf_parameter: Callable[[UserId, str, str], Awaitable[None]],
) -> Callable[[UserId], Awaitable[None]]:
    """Provide a helper that makes one stored user violate the domain KDF rules."""

    async def _corrupt(user_id: UserId) -> None:
        await overwrite_stored_kdf_parameter(user_id, "memory_kb", "1024")

    return _corrupt


@pytest.fixture
def overwrite_stored_kdf_parameter(
    session_factory: async_sessionmaker[AsyncSession],
) -> Callable[[UserId, str, str], Awaitable[None]]:
    """Provide a helper that stores a raw JSON value as one KDF parameter of a user."""

    async def _overwrite(user_id: UserId, parameter: str, json_value: str) -> None:
        async with session_factory() as session:
            await session.execute(
                text(
                    "UPDATE users SET kdf_configuration = "
                    "jsonb_set(kdf_configuration, ARRAY[:parameter], "
                    "CAST(:json_value AS jsonb)) "
                    "WHERE id = :id"
                ),
                {
                    "id": user_id.value,
                    "parameter": parameter,
                    "json_value": json_value,
                },
            )
            await session.commit()

    return _overwrite


@pytest.fixture
def overwrite_stored_kdf_configuration(
    session_factory: async_sessionmaker[AsyncSession],
) -> Callable[[UserId, str], Awaitable[None]]:
    """Provide a helper that stores a raw jsonb expression as a user's whole KDF config.

    The expression is spliced into the statement, so it must be a literal of the
    test, never an external value.
    """

    async def _overwrite(user_id: UserId, jsonb_expression: str) -> None:
        async with session_factory() as session:
            await session.execute(
                text(
                    f"UPDATE users SET kdf_configuration = {jsonb_expression} "  # noqa: S608
                    "WHERE id = :id"
                ),
                {"id": user_id.value},
            )
            await session.commit()

    return _overwrite


@pytest.fixture
def corrupt_stored_sessions(
    session_factory: async_sessionmaker[AsyncSession],
) -> Callable[[], Awaitable[None]]:
    """Provide a helper that makes every stored session violate the domain rules."""

    async def _corrupt() -> None:
        async with session_factory() as session:
            # The check constraint is the only thing keeping such a row out; the
            # connection's transaction is rolled back at the end of the test.
            await session.execute(
                text(
                    "ALTER TABLE sessions "
                    "DROP CONSTRAINT ck_sessions_last_use_after_issue"
                )
            )
            await session.execute(
                text("UPDATE sessions SET last_used_at = issued_at - interval '1 hour'")
            )
            await session.commit()

    return _corrupt


@pytest.fixture
def user_factory() -> type[UserFactory]:
    """Expose the UserFactory for integration tests."""
    return UserFactory
