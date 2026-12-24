from collections.abc import Iterator

import pytest

# Loads the whole application: an error is discovered only once the module that
# defines it is imported, and this file must see them all when it runs on its own.
import babylon.main  # noqa: F401
from babylon.auth.application.exceptions import UserNotFoundError
from babylon.auth.domain.exceptions import InvalidCredentialsError
from babylon.auth.presentation.error_details import AUTH_ERROR_DETAILS
from babylon.shared.domain.exceptions import (
    AuthenticationError,
    ConflictError,
    DomainError,
    DomainValidationError,
    NotFoundError,
)
from babylon.shared.presentation.exception_handlers import STATUS_CODE_BY_ROOT

_ROOTS = (DomainValidationError, AuthenticationError, NotFoundError, ConflictError)


def _subclasses_of(root: type[DomainError]) -> Iterator[type[DomainError]]:
    for subclass in root.__subclasses__():
        yield subclass
        yield from _subclasses_of(subclass)


def _application_errors() -> list[type[DomainError]]:
    """Return the errors defined by the application, roots excluded."""
    return [
        error
        for error in _subclasses_of(DomainError)
        if error.__module__.startswith("babylon.") and error not in _ROOTS
    ]


_ERRORS = _application_errors()
_ERRORS_WITH_STATIC_DETAIL = [
    error for error in _ERRORS if not issubclass(error, DomainValidationError)
]


class TestExceptionMappingTables:
    def test_errors_of_every_layer_are_discovered(self) -> None:
        assert InvalidCredentialsError in _ERRORS_WITH_STATIC_DETAIL
        assert UserNotFoundError in _ERRORS_WITH_STATIC_DETAIL

    @pytest.mark.parametrize("error", _ERRORS, ids=lambda error: error.__name__)
    def test_every_error_falls_under_a_mapped_root(
        self, error: type[DomainError]
    ) -> None:
        assert issubclass(error, tuple(STATUS_CODE_BY_ROOT))

    @pytest.mark.parametrize(
        "error", _ERRORS_WITH_STATIC_DETAIL, ids=lambda error: error.__name__
    )
    def test_every_error_code_has_a_client_detail(
        self, error: type[DomainError]
    ) -> None:
        assert AUTH_ERROR_DETAILS[error.code]
