import asyncpg
import pytest
from sqlalchemy.exc import DBAPIError

from babylon.shared.infrastructure.database.availability import (
    reporting_unavailability,
)
from babylon.shared.infrastructure.database.exceptions import DatabaseUnavailableError


def _wrapped_by_the_dialect(cause: Exception) -> DBAPIError:
    """Wrap a driver error that SQLAlchemy does not count as a disconnection."""
    translated_error = Exception(str(cause))
    translated_error.__cause__ = cause
    return DBAPIError("SELECT 1", None, translated_error)


@pytest.mark.parametrize(
    "error",
    [
        # Dialect initialisation on the first connection of an engine.
        _wrapped_by_the_dialect(
            asyncpg.ConnectionDoesNotExistError("connection was closed")
        ),
        # A rollback or a ping after the server's last message, before the close.
        asyncpg.InternalClientError("another operation is in progress"),
    ],
    ids=["lost_while_the_engine_initialises", "lost_before_the_socket_closes"],
)
def test_a_loss_that_sqlalchemy_does_not_flag_is_reported_as_unavailable(
    error: Exception,
) -> None:
    with pytest.raises(DatabaseUnavailableError) as raised, reporting_unavailability():
        raise error

    assert raised.value.__cause__ is error


def test_a_wrapped_error_of_a_working_connection_propagates_unchanged() -> None:
    error = _wrapped_by_the_dialect(asyncpg.LockNotAvailableError("lock timeout"))

    with pytest.raises(DBAPIError) as raised, reporting_unavailability():
        raise error

    assert raised.value is error
