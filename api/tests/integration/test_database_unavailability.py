import asyncio
from collections.abc import AsyncGenerator, Awaitable, Callable
from datetime import UTC, datetime

import asyncpg
import pytest
from sqlalchemy import URL, make_url, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from babylon.auth.domain.entities import Session
from babylon.auth.domain.value_objects import SessionTokenHash, UserId
from babylon.auth.infrastructure.database.uow import SqlAlchemyUnitOfWork
from babylon.shared.infrastructure.database import availability
from babylon.shared.infrastructure.database.exceptions import DatabaseUnavailableError

from .factories import SessionFactory, UserFactory

_DEADLINE_SECONDS = 5

type _Operation = Callable[[SqlAlchemyUnitOfWork], Awaitable[object]]


def _a_user_id() -> UserId:
    return UserFactory.build().id


def _a_session() -> Session:
    return SessionFactory.build(user_id=_a_user_id(), last_used_at=datetime.now(UTC))


def _a_token_hash() -> SessionTokenHash:
    return _a_session().token_hash


# Every operation of the unit of work that makes a round-trip to the database.
_DATABASE_OPERATIONS: dict[str, _Operation] = {
    "users.add": lambda uow: uow.users.add(UserFactory.build()),
    "users.update": lambda uow: uow.users.update(UserFactory.build()),
    "users.find_by_id_for_update": lambda uow: uow.users.find_by_id_for_update(
        _a_user_id()
    ),
    "users.find_by_username_index": lambda uow: uow.users.find_by_username_index(
        UserFactory.build().username_index
    ),
    "users.find_by_username_index_for_update": lambda uow: (
        uow.users.find_by_username_index_for_update(UserFactory.build().username_index)
    ),
    "sessions.add": lambda uow: uow.sessions.add(_a_session()),
    "sessions.find_by_token_hash": lambda uow: uow.sessions.find_by_token_hash(
        _a_token_hash()
    ),
    "sessions.find_all_of_user": lambda uow: uow.sessions.find_all_of_user(
        _a_user_id()
    ),
    "sessions.record_use": lambda uow: uow.sessions.record_use(_a_session()),
    "sessions.delete": lambda uow: uow.sessions.delete(_a_token_hash()),
    "sessions.delete_if_unchanged": lambda uow: uow.sessions.delete_if_unchanged(
        _a_session()
    ),
    "sessions.delete_all_of_user": lambda uow: uow.sessions.delete_all_of_user(
        _a_user_id()
    ),
    "commit": lambda uow: uow.commit(),
    "rollback": lambda uow: uow.rollback(),
}


@pytest.fixture
async def session(
    committing_session_factory: async_sessionmaker[AsyncSession],
) -> AsyncGenerator[AsyncSession]:
    async with committing_session_factory() as database_session:
        yield database_session


@pytest.fixture
def lost_uow(session: AsyncSession) -> SqlAlchemyUnitOfWork:
    """Provide a unit of work over the session whose connection the test kills."""
    return SqlAlchemyUnitOfWork(session_factory=lambda: session)


async def _driver_connection(session: AsyncSession) -> asyncpg.Connection:
    connection = await session.connection()
    pooled_connection = await connection.get_raw_connection()
    driver_connection = pooled_connection.driver_connection
    assert isinstance(driver_connection, asyncpg.Connection)
    return driver_connection


async def _terminate_backend(engine: AsyncEngine, process_id: int) -> None:
    async with engine.connect() as administrator:
        await administrator.execute(
            text("SELECT pg_terminate_backend(:process_id)"),
            {"process_id": process_id},
        )


async def _kill_connection(engine: AsyncEngine, session: AsyncSession) -> None:
    """Terminate the connection of an open transaction and wait for the driver."""
    # The driver opens its transaction with the first statement only: without
    # one, a commit or a rollback would not reach the server.
    await session.execute(text("SELECT 1"))
    driver_connection = await _driver_connection(session)
    closed = asyncio.Event()
    driver_connection.add_termination_listener(lambda _connection: closed.set())

    await _terminate_backend(engine, driver_connection.get_server_pid())

    async with asyncio.timeout(_DEADLINE_SECONDS):
        await closed.wait()


async def _wait_until_blocked(engine: AsyncEngine, process_id: int) -> None:
    query = text("SELECT wait_event_type FROM pg_stat_activity WHERE pid = :process_id")
    async with asyncio.timeout(_DEADLINE_SECONDS), engine.connect() as observer:
        while await observer.scalar(query, {"process_id": process_id}) != "Lock":
            # A new transaction, so that the statistics are read again.
            await observer.rollback()
            await asyncio.sleep(0.01)


@pytest.mark.parametrize(
    "operation", _DATABASE_OPERATIONS.values(), ids=_DATABASE_OPERATIONS.keys()
)
async def test_an_operation_on_a_killed_connection_is_reported_as_unavailable(
    engine: AsyncEngine,
    session: AsyncSession,
    lost_uow: SqlAlchemyUnitOfWork,
    operation: _Operation,
) -> None:
    async with lost_uow:
        await _kill_connection(engine, session)

        with pytest.raises(DatabaseUnavailableError):
            await operation(lost_uow)


@pytest.mark.parametrize("operation_name", ["users.find_by_username_index", "commit"])
async def test_leaving_after_a_failed_operation_keeps_reporting_unavailability(
    engine: AsyncEngine,
    session: AsyncSession,
    lost_uow: SqlAlchemyUnitOfWork,
    operation_name: str,
) -> None:
    async def fail_inside_the_unit_of_work() -> None:
        async with lost_uow:
            await _kill_connection(engine, session)
            await _DATABASE_OPERATIONS[operation_name](lost_uow)

    with pytest.raises(DatabaseUnavailableError):
        await fail_inside_the_unit_of_work()


async def test_leaving_without_commit_on_a_killed_connection_reports_unavailability(
    engine: AsyncEngine,
    session: AsyncSession,
    lost_uow: SqlAlchemyUnitOfWork,
) -> None:
    with pytest.raises(DatabaseUnavailableError):
        async with lost_uow:
            await _kill_connection(engine, session)


async def test_a_connection_killed_during_a_statement_is_reported_as_unavailable(
    engine: AsyncEngine,
    session: AsyncSession,
    lost_uow: SqlAlchemyUnitOfWork,
) -> None:
    async with engine.connect() as blocker:
        await blocker.execute(text("LOCK TABLE users IN ACCESS EXCLUSIVE MODE"))
        process_id = (await _driver_connection(session)).get_server_pid()

        async def find_while_the_table_is_locked() -> None:
            async with lost_uow:
                statement = asyncio.create_task(
                    lost_uow.users.find_by_username_index(
                        UserFactory.build().username_index
                    )
                )
                await _wait_until_blocked(engine, process_id)
                await _terminate_backend(engine, process_id)
                await statement

        with pytest.raises(DatabaseUnavailableError):
            await find_while_the_table_is_locked()


@pytest.mark.parametrize(
    "make_refused",
    [
        lambda url: url.set(password=f"not-{url.password}"),
        lambda url: url.set(database="missing_database"),
    ],
    ids=["wrong_password", "unknown_database"],
)
async def test_a_connection_the_server_refuses_is_reported_as_unavailable(
    test_database_url: str, make_refused: Callable[[URL], URL]
) -> None:
    url = make_refused(make_url(test_database_url))

    engine = create_async_engine(url)
    try:
        uow = SqlAlchemyUnitOfWork(async_sessionmaker(bind=engine))

        with pytest.raises(DatabaseUnavailableError):
            async with uow:
                await uow.users.find_by_username_index(
                    UserFactory.build().username_index
                )
    finally:
        await engine.dispose()


async def test_an_exhausted_connection_pool_is_reported_as_unavailable(
    test_database_url: str,
) -> None:
    engine = create_async_engine(
        test_database_url, pool_size=1, max_overflow=0, pool_timeout=0.05
    )
    try:
        async with engine.connect():
            uow = SqlAlchemyUnitOfWork(async_sessionmaker(bind=engine))

            with pytest.raises(DatabaseUnavailableError):
                async with uow:
                    await uow.users.find_by_username_index(
                        UserFactory.build().username_index
                    )
    finally:
        await engine.dispose()


async def test_a_lock_timeout_is_not_reported_as_unavailable(
    engine: AsyncEngine,
    session: AsyncSession,
    lost_uow: SqlAlchemyUnitOfWork,
) -> None:
    async with engine.connect() as blocker:
        await blocker.execute(text("LOCK TABLE users IN ACCESS EXCLUSIVE MODE"))

        async def find_while_the_table_is_locked() -> None:
            async with lost_uow:
                await session.execute(text("SET LOCAL lock_timeout = '50ms'"))
                await lost_uow.users.find_by_username_index(
                    UserFactory.build().username_index
                )

        with pytest.raises(DBAPIError, match="lock timeout"):
            await find_while_the_table_is_locked()


async def test_a_wait_for_a_lock_beyond_the_limit_is_reported_as_unavailable(
    engine: AsyncEngine,
    session: AsyncSession,
    lost_uow: SqlAlchemyUnitOfWork,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async with engine.connect() as blocker:
        await blocker.execute(text("LOCK TABLE users IN ACCESS EXCLUSIVE MODE"))
        # Connect before the limit is shortened.
        await session.execute(text("SELECT 1"))
        monkeypatch.setattr(availability, "OPERATION_LIMIT_SECONDS", 0.2)

        with pytest.raises(DatabaseUnavailableError):
            async with lost_uow:
                await lost_uow.users.find_by_username_index(
                    UserFactory.build().username_index
                )
