import asyncio

import asyncpg
import pytest
from sqlalchemy.exc import DBAPIError

from babylon.shared.infrastructure.database import availability
from babylon.shared.infrastructure.database.availability import (
    bounded_database_operation,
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
async def test_a_loss_that_sqlalchemy_does_not_flag_is_reported_as_unavailable(
    error: Exception,
) -> None:
    with pytest.raises(DatabaseUnavailableError) as raised:
        async with bounded_database_operation():
            raise error

    assert raised.value.__cause__ is error


async def test_a_wrapped_error_of_a_working_connection_propagates_unchanged() -> None:
    error = _wrapped_by_the_dialect(asyncpg.LockNotAvailableError("lock timeout"))

    with pytest.raises(DBAPIError) as raised:
        async with bounded_database_operation():
            raise error

    assert raised.value is error


def test_an_operation_ends_within_the_documented_eight_seconds() -> None:
    assert availability.OPERATION_LIMIT_SECONDS == 5
    assert availability.CLOSE_LIMIT_SECONDS == 1
    backstop_seconds = (
        availability.OPERATION_LIMIT_SECONDS
        + availability.CLOSE_LIMIT_SECONDS
        + availability.BACKSTOP_MARGIN_SECONDS
    )
    assert backstop_seconds + availability.CLOSE_LIMIT_SECONDS == 8


async def test_an_operation_is_interrupted_at_its_own_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(availability, "OPERATION_LIMIT_SECONDS", 0.05)
    # Out of reach, so that only the limit of the operation can interrupt it.
    monkeypatch.setattr(availability, "BACKSTOP_MARGIN_SECONDS", 60)

    async with asyncio.timeout(5):
        with pytest.raises(DatabaseUnavailableError):
            async with bounded_database_operation():
                await asyncio.Event().wait()


async def test_the_cleanup_of_an_interrupted_operation_has_the_time_to_close(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A second interruption during the close would leak the connection."""
    monkeypatch.setattr(availability, "OPERATION_LIMIT_SECONDS", 0.01)
    # The close outlasts the margin, so the backstop has to leave room for both.
    monkeypatch.setattr(availability, "CLOSE_LIMIT_SECONDS", 0.5)
    monkeypatch.setattr(availability, "BACKSTOP_MARGIN_SECONDS", 0.25)
    is_closed = False

    async def wait_then_close() -> None:
        nonlocal is_closed
        try:
            await asyncio.Event().wait()
        finally:
            await asyncio.sleep(availability.CLOSE_LIMIT_SECONDS)
            is_closed = True

    with pytest.raises(DatabaseUnavailableError):
        async with bounded_database_operation():
            await wait_then_close()

    assert is_closed
