"""Database-related exceptions for the Babylon backend."""


class DatabaseError(Exception):
    """Base class for database-related exceptions."""

    pass


class CorruptedRecordError(DatabaseError):
    """Raised when a persisted record violates the current domain rules.

    The message carries only the entity name and record id, never field values.
    """

    def __init__(self, entity: str, record_id: str) -> None:
        super().__init__(f"Persisted {entity} '{record_id}' violates domain rules.")


class DatabaseUnavailableError(DatabaseError):
    """Raised when the database is unreachable or does not answer in time.

    After a write it means that the outcome is unknown, not that nothing was
    stored: a commit that reached the server before the connection was lost, or
    the time limit expired, may still be applied. Only a transaction whose commit
    was never sent is certainly not stored. So a client that gets the resulting
    503 has to check the state before it repeats a write, and nothing in the API
    retries on its own.
    """

    def __init__(self, message: str = "Database is unavailable.") -> None:
        super().__init__(message)
