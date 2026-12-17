"""Semantic roots of the domain exception hierarchy.

Every domain error derives from exactly one root, and each root names one way a
request can fail: callers handle all the errors under a root in the same way.
The roots live in the innermost layer so that application errors can derive
from them too.
"""


class DomainError(Exception):
    """Base class for all domain exceptions."""

    pass


class DomainValidationError(DomainError):
    """Raised when a value object or entity violates a business rule."""

    def __init__(self, entity: str, reason: str) -> None:
        self.entity = entity
        self.reason = reason
        self.message = f"Validation failed for {entity}: {reason}"
        super().__init__(self.message)


class NotFoundError(DomainError):
    """Raised when a requested aggregate does not exist."""

    pass


class ConflictError(DomainError):
    """Raised when a change conflicts with the stored state of an aggregate."""

    pass
