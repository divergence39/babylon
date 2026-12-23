"""The limits on the wait for the database, and the rule that reports it unavailable."""

import asyncio
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from typing import override

import asyncpg
from sqlalchemy.exc import DBAPIError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError

from babylon.shared.infrastructure.database.exceptions import DatabaseUnavailableError

# Covers waiting for a connection, opening or checking it, and the statement with
# its waits for a lock.
OPERATION_LIMIT_SECONDS: float = 5
CLOSE_LIMIT_SECONDS: float = 1
# Keeps the backstop from interrupting a close in progress, which would leave the
# connection checked out of the pool.
BACKSTOP_MARGIN_SECONDS: float = 1


class BoundedCloseConnection(asyncpg.Connection):  # type: ignore[misc]
    """Connection that closes in a limited time even if the server does not answer.

    The ``timeout`` of asyncpg does not cover the wait for the server to confirm the
    cancellation of a statement.
    """

    @override
    async def close(self, **options: float | None) -> None:
        async with asyncio.timeout(CLOSE_LIMIT_SECONDS):
            await super().close(**options)


@asynccontextmanager
async def bounded_database_operation() -> AsyncGenerator[None]:
    """Limit an operation, and raise ``DatabaseUnavailableError`` if it cannot run.

    Wrap a round-trip to the database. Every other error propagates unchanged: a
    lock timeout or a constraint violation happens on a working connection.

    Why a backstop:
        A timeout interrupts only once. When it interrupts the pre-ping of
        SQLAlchemy, the rollback that follows waits for the server again. This is
        the worst case: with the close, the operation ends after 8 seconds.

    Why not ``OperationalError``:
        The asyncpg dialect of SQLAlchemy never raises it. The database is
        unavailable when one of these is raised instead:

        - ``OSError``: the network failed, for instance with a refused
          connection, an unknown host or the built-in ``TimeoutError``.
        - ``asyncpg.PostgresError``, unwrapped: the server refused a connection
          attempt, for instance for a wrong password, an unknown database, too
          many connections or because it is starting up.
        - ``asyncpg.InternalClientError``, unwrapped: an operation fell between
          the server's last message and the closing of the socket. It can also
          be a defect of the driver: the 503 log still names the type.
        - SQLAlchemy's ``TimeoutError``: the connection pool is exhausted.
        - ``DBAPIError`` with ``connection_invalidated``, or caused by an
          ``asyncpg.PostgresConnectionError``: an open connection was lost.
          SQLAlchemy does not flag the loss while it initialises its dialect.

    Raises:
        DatabaseUnavailableError: Chained to the original error.
    """
    backstop_seconds = (
        OPERATION_LIMIT_SECONDS + CLOSE_LIMIT_SECONDS + BACKSTOP_MARGIN_SECONDS
    )
    try:
        async with (
            asyncio.timeout(backstop_seconds),
            asyncio.timeout(OPERATION_LIMIT_SECONDS),
        ):
            yield
    except (
        OSError,
        asyncpg.PostgresError,
        asyncpg.InternalClientError,
        PoolTimeoutError,
    ) as exc:
        raise DatabaseUnavailableError() from exc
    except DBAPIError as exc:
        cause = getattr(exc.orig, "__cause__", None)
        lost = isinstance(cause, asyncpg.PostgresConnectionError)
        if not (exc.connection_invalidated or lost):
            raise
        raise DatabaseUnavailableError() from exc
