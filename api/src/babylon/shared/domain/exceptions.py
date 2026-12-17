"""Semantic roots of the domain exception hierarchy.

Every raisable domain error has a stable ``code`` and derives from exactly one
root. The roots are abstract categories that are never raised: each names one
way a request can fail, and the presentation layer maps it to one HTTP status,
so callers handle all the errors under a root in the same way. The roots live
in the innermost layer so that application errors can derive from them too.
"""

from typing import Any, ClassVar


class MissingErrorCodeError(TypeError):
    """Raised when a domain error class is defined without a code."""

    def __init__(self, error_name: str) -> None:
        super().__init__(f"{error_name} must declare a code.")


class ErrorWithoutRootError(TypeError):
    """Raised when a domain error class derives from the base, not from a root."""

    def __init__(self, error_name: str) -> None:
        super().__init__(
            f"{error_name} must derive from a root, not from DomainError directly."
        )


class DomainError(Exception):
    """Base class for all domain exceptions.

    Every raisable error declares its stable, machine-readable ``code``, which
    clients and the HTTP layer rely on, and derives from a root. Both rules are
    enforced when the class is defined, so a violation fails at import time
    instead of surfacing as a 500.

    A root is an abstract category that sets the HTTP status of its errors and
    is never raised. It declares itself with the ``root=True`` class keyword and
    needs no code. DomainValidationError is the only root with a code, shared by
    all its subclasses, which differ by the detail they carry.

    Attributes:
        code (str): Stable, machine-readable identifier of the error.
    """

    code: ClassVar[str]

    def __init_subclass__(cls, root: bool = False, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        if root:
            return
        # Checked on the direct bases, so that listing the base next to a root
        # does not bypass the rule.
        if DomainError in cls.__bases__:
            raise ErrorWithoutRootError(cls.__name__)
        if not hasattr(cls, "code"):
            raise MissingErrorCodeError(cls.__name__)


class DomainValidationError(DomainError, root=True):
    """Raised when a value object or entity violates a business rule."""

    code = "VALIDATION_ERROR"

    def __init__(self, entity: str, reason: str) -> None:
        self.entity = entity
        self.reason = reason
        self.message = f"Validation failed for {entity}: {reason}"
        super().__init__(self.message)


class AuthenticationError(DomainError, root=True):
    """Raised when the caller cannot prove who they are."""

    pass


class NotFoundError(DomainError, root=True):
    """Raised when a requested aggregate does not exist."""

    pass


class ConflictError(DomainError, root=True):
    """Raised when a change conflicts with the stored state of an aggregate."""

    pass
