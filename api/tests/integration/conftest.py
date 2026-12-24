import os
from collections.abc import AsyncGenerator, Generator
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

from babylon.auth.domain.entities import User
from babylon.auth.infrastructure.database.uow import SqlAlchemyUnitOfWork

from .factories import (
    DEFAULT_AUTHENTICATION_KEY,
    EXISTING_USER_LOOKUP_VALUE,
    UserFactory,
    compute_test_username_index,
)
from .persistence import store_user

_TEST_DB_USER = os.getenv("TEST_DB_USER", "zk_admin")
_TEST_DB_PASSWORD = os.getenv("TEST_DB_PASSWORD", "local_development_password")
_TEST_DB_NAME = os.getenv("TEST_DB_NAME", "zk_vault_test")
# Shorter than OPERATION_LIMIT_SECONDS, which would hide the lock timeout.
LOCK_TIMEOUT_MILLISECONDS = "3000"
ALEMBIC_INI_PATH = Path(__file__).resolve().parents[2] / "alembic.ini"


def postgres_container() -> PostgresContainer:
    return (
        PostgresContainer(
            image="postgres:18-alpine",
            username=_TEST_DB_USER,
            password=_TEST_DB_PASSWORD,
            dbname=_TEST_DB_NAME,
            driver="asyncpg",
        )
        .with_env("PGDATA", "/var/lib/postgresql/data/pgdata")
        .with_kwargs(tmpfs={"/var/lib/postgresql/data": "rw"})
    )


@pytest.fixture(scope="session")
def alembic_config() -> Config:
    return Config(str(ALEMBIC_INI_PATH))


@pytest.fixture(scope="session")
def test_database_url() -> Generator[str]:
    with postgres_container() as postgres:
        yield postgres.get_connection_url(driver="asyncpg")


@pytest.fixture(scope="session", autouse=True, name="_apply_migrations")
def apply_migrations(
    alembic_config: Config,
    test_database_url: str,
) -> None:
    alembic_config.set_main_option("sqlalchemy.url", test_database_url)

    command.upgrade(alembic_config, "head")


@pytest.fixture(scope="session")
async def engine(test_database_url: str) -> AsyncGenerator[AsyncEngine]:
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
    to one rolled-back connection cannot do. ``committed_user`` removes the user
    it provides; anything else such a test commits must be removed by the test.
    """
    return async_sessionmaker(bind=committing_engine, expire_on_commit=False)


@pytest.fixture
async def committed_user(
    committing_session_factory: async_sessionmaker[AsyncSession],
) -> AsyncGenerator[User]:
    """Provide a user committed for real, and remove it once the test is over.

    The user logs in with EXISTING_USER_LOOKUP_VALUE and the default
    Authentication Key.
    """
    user = UserFactory.build(
        username_index=compute_test_username_index(EXISTING_USER_LOOKUP_VALUE),
        authentication_key=DEFAULT_AUTHENTICATION_KEY,
    )
    await store_user(
        SqlAlchemyUnitOfWork(session_factory=committing_session_factory), user
    )

    yield user

    # The user's sessions go with it: the database cascades the deletion.
    async with committing_session_factory() as db_session:
        await db_session.execute(
            text("DELETE FROM users WHERE id = :id"), {"id": user.id.value}
        )
        await db_session.commit()


@pytest.fixture
async def connection(engine: AsyncEngine) -> AsyncGenerator[AsyncConnection]:
    conn = await engine.connect()
    trans = await conn.begin()

    yield conn

    await trans.rollback()
    await conn.close()


@pytest.fixture
def session_factory(connection: AsyncConnection) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(
        bind=connection,
        expire_on_commit=False,
        join_transaction_mode="create_savepoint",
    )


@pytest.fixture
def uow(session_factory: async_sessionmaker[AsyncSession]) -> SqlAlchemyUnitOfWork:
    return SqlAlchemyUnitOfWork(session_factory=session_factory)


@pytest.fixture
async def db_session(
    session_factory: async_sessionmaker[AsyncSession],
) -> AsyncGenerator[AsyncSession]:
    async with session_factory() as session:
        yield session
