"""Semantic roots of the domain exception hierarchy.

Every domain error derives from exactly one root, and each root names one way a
request can fail: callers handle all the errors under a root in the same way.
The roots live in the innermost layer so that application errors can derive
from them too.
"""

from typing import Any, ClassVar


class MissingErrorCodeError(TypeError):
    """Raised when a domain error class is defined without a code."""

    def __init__(self, error_name: str) -> None:
        super().__init__(f"{error_name} must declare a code.")


class DomainError(Exception):
    """Base class for all domain exceptions.

    Every error below a root declares its stable, machine-readable ``code``,
    which clients and the HTTP layer rely on. A class defined without one is
    rejected at import time. The roots, which derive directly from this class,
    only group errors: they declare no code, except DomainValidationError, which
    shares one among all its subclasses.

    Attributes:
        code (str): Stable, machine-readable identifier of the error.
    """

    code: ClassVar[str]

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        is_root = DomainError in cls.__bases__
        if not is_root and not hasattr(cls, "code"):
            raise MissingErrorCodeError(cls.__name__)


class DomainValidationError(DomainError):
    """Raised when a value object or entity violates a business rule."""

    code = "VALIDATION_ERROR"

    def __init__(self, entity: str, reason: str) -> None:
        self.entity = entity
        self.reason = reason
        self.message = f"Validation failed for {entity}: {reason}"
        super().__init__(self.message)


class AuthenticationError(DomainError):
    """Raised when the caller cannot prove who they are."""

    pass


class NotFoundError(DomainError):
    """Raised when a requested aggregate does not exist."""

    pass


class ConflictError(DomainError):
    """Raised when a change conflicts with the stored state of an aggregate."""

    pass
