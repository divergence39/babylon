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
    """Raised when the database is unreachable or unavailable."""

    def __init__(self, message: str = "Database is unavailable.") -> None:
        super().__init__(message)
