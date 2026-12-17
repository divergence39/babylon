from collections.abc import Iterator

import pytest

import babylon.auth.application.exceptions as auth_application_exceptions
import babylon.auth.domain.exceptions as auth_domain_exceptions
from babylon.auth.application.exceptions import UserNotFoundError
from babylon.auth.domain.exceptions import (
    InvalidCredentialsError,
    UserAlreadyExistsError,
    UserConcurrencyError,
    UserValidationError,
)
from babylon.shared.domain.exceptions import (
    AuthenticationError,
    ConflictError,
    DomainError,
    DomainValidationError,
    NotFoundError,
)


def _subclasses_of(root: type[DomainError]) -> Iterator[type[DomainError]]:
    for subclass in root.__subclasses__():
        yield subclass
        yield from _subclasses_of(subclass)


_AUTH_ERRORS = [
    error
    for error in _subclasses_of(DomainError)
    if error.__module__
    in {auth_domain_exceptions.__name__, auth_application_exceptions.__name__}
]


class TestSemanticRoots:
    @pytest.mark.parametrize(
        "root", [AuthenticationError, ConflictError, NotFoundError]
    )
    def test_roots_derive_from_the_domain_error_base(
        self, root: type[DomainError]
    ) -> None:
        assert issubclass(root, DomainError)

    def test_a_taken_username_is_a_conflict(self) -> None:
        assert issubclass(UserAlreadyExistsError, ConflictError)

    def test_a_concurrent_modification_is_a_conflict(self) -> None:
        assert issubclass(UserConcurrencyError, ConflictError)

    def test_concurrency_error_message_names_the_user_for_diagnosis(self) -> None:
        error = UserConcurrencyError("user-1")

        assert error.user_id == "user-1"
        assert "user-1" in str(error)

    def test_already_exists_message_carries_no_username_derived_value(self) -> None:
        assert str(UserAlreadyExistsError()) == (
            "User with the given username already exists."
        )

    def test_invalid_credentials_are_an_authentication_failure(self) -> None:
        assert issubclass(InvalidCredentialsError, AuthenticationError)

    def test_invalid_credentials_are_not_a_validation_failure(self) -> None:
        assert not issubclass(InvalidCredentialsError, DomainValidationError)


class TestErrorCodes:
    @pytest.mark.parametrize(
        ("error", "expected_code"),
        [
            (InvalidCredentialsError, "INVALID_CREDENTIALS"),
            (UserNotFoundError, "USER_NOT_FOUND"),
            (UserAlreadyExistsError, "USER_ALREADY_EXISTS"),
            (UserConcurrencyError, "USER_CONCURRENT_MODIFICATION"),
            (DomainValidationError, "VALIDATION_ERROR"),
            (UserValidationError, "VALIDATION_ERROR"),
        ],
    )
    def test_codes_are_stable_identifiers(
        self, error: type[DomainError], expected_code: str
    ) -> None:
        assert error.code == expected_code

    def test_auth_errors_are_discovered(self) -> None:
        assert len(_AUTH_ERRORS) > 0

    @pytest.mark.parametrize("error", _AUTH_ERRORS, ids=lambda error: error.__name__)
    def test_every_auth_error_has_a_code(self, error: type[DomainError]) -> None:
        assert isinstance(error.code, str)

    def test_an_error_without_a_code_cannot_be_defined(self) -> None:
        with pytest.raises(TypeError, match="code"):

            class _CodelessError(NotFoundError):
                pass
