"""How long the API waits for the database, and when it reports it as unavailable."""

import asyncio
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

import asyncpg
from sqlalchemy.exc import DBAPIError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError

from babylon.shared.infrastructure.database.exceptions import DatabaseUnavailableError

# How long one operation may take: waiting for a free connection, opening or
# checking it, and running the statement. The queries of the API take
# milliseconds, so only a database in trouble takes this long. A wait for a lock
# counts as well: one that exceeds the limit is reported as unavailability.
OPERATION_LIMIT_SECONDS: float = 5
# How long closing a connection may take. A database that answers needs
# milliseconds, and one that does not gets its socket aborted.
CLOSE_LIMIT_SECONDS: float = 1
# How long after the operation and close limits the cleanup of an interrupted
# operation is interrupted in its turn. Without a margin the interruption could hit
# SQLAlchemy while it discards the connection, whose place in the pool would then
# stay taken until the garbage collector runs.
BACKSTOP_MARGIN_SECONDS: float = 1


class BoundedCloseConnection(asyncpg.Connection):  # type: ignore[misc]
    """Driver connection that closes in a limited time, whatever the server does.

    After an interrupted statement asyncpg waits for the server to confirm the
    cancellation, in ``close`` too, and the ``timeout`` of ``close`` does not cover
    that wait. SQLAlchemy closes the connections it discards, so without this
    limit a database that does not answer blocks the cleanup.
    """

    async def close(self, *, timeout: float | None = None) -> None:  # noqa: ASYNC109
        """Close the connection, aborting it if the server does not answer."""
        async with asyncio.timeout(CLOSE_LIMIT_SECONDS):
            await super().close(timeout=timeout)


@asynccontextmanager
async def bounded_database_operation() -> AsyncGenerator[None]:
    """Limit an operation, and report a database that cannot be used.

    Wrap a round-trip to the database. Every other error propagates unchanged: a
    lock timeout or a constraint violation happens on a working connection.

    Why two limits:
        The first one interrupts the operation. If that happens while SQLAlchemy
        checks a pooled connection, the check rolls its transaction back, and the
        driver makes the rollback wait for the server again. A timeout interrupts
        only once, so the second one, the backstop, interrupts that wait. The
        connection is then closed, within its own limit: an operation ends at most
        ``CLOSE_LIMIT_SECONDS`` after the backstop, 8 seconds from its start.

    Why not ``OperationalError``:
        The asyncpg dialect of SQLAlchemy never raises it. The database is
        unavailable when one of these is raised instead:

        - ``OSError``: the network failed, for instance with a refused
          connection or an unknown host, or a limit expired: the built-in
          ``TimeoutError`` is an ``OSError``.
        - ``asyncpg.PostgresError``, unwrapped: the server refused a connection
          attempt, for instance for a wrong password, an unknown database, too
          many connections or because it is starting up.
        - ``asyncpg.InternalClientError``, unwrapped: an operation fell between
          the server's last message and the closing of the socket. It can also
          be a defect of the driver: the 503 log still names the type.
        - SQLAlchemy's ``TimeoutError``: the connection pool is exhausted, and its
          own timeout is shorter than the limit of the operation.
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
