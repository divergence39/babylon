"""The rule that tells an unavailable database from any other database error."""

from collections.abc import Iterator
from contextlib import contextmanager

import asyncpg
from sqlalchemy.exc import DBAPIError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError

from babylon.shared.infrastructure.database.exceptions import DatabaseUnavailableError


@contextmanager
def reporting_unavailability() -> Iterator[None]:
    """Raise ``DatabaseUnavailableError`` if the database cannot be used.

    Wrap a round-trip to the database. Every other error propagates unchanged: a
    lock timeout or a constraint violation happens on a working connection.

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
    try:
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
