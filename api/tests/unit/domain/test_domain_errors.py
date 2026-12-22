from collections.abc import Callable

import pytest

from babylon.auth.domain.exceptions import (
    AggregateVersionValidationError,
    AuthenticationKeyValidationError,
    AuthenticationVerifierValidationError,
    InvalidCredentialsError,
    InvalidSessionError,
    KdfConfigurationValidationError,
    MasterPasswordSaltValidationError,
    SessionTokenHashValidationError,
    SessionTokenValidationError,
    SessionValidationError,
    UserAlreadyExistsError,
    UserConcurrencyError,
    UserIdValidationError,
    UsernameHashValidationError,
    UsernameIndexValidationError,
    UserValidationError,
)
from babylon.shared.domain.exceptions import (
    AuthenticationError,
    ConflictError,
    DomainError,
    DomainValidationError,
    ErrorWithoutRootError,
    MissingErrorCodeError,
    NotFoundError,
)

# Every validation error, with the name of the object it is about.
_VALIDATION_ERRORS: list[tuple[Callable[[str], DomainValidationError], str]] = [
    (UserValidationError, "User"),
    (UserIdValidationError, "UserId"),
    (UsernameHashValidationError, "UsernameHash"),
    (UsernameIndexValidationError, "UsernameIndex"),
    (MasterPasswordSaltValidationError, "MasterPasswordSalt"),
    (AuthenticationKeyValidationError, "AuthenticationKey"),
    (AuthenticationVerifierValidationError, "AuthenticationVerifier"),
    (SessionTokenValidationError, "SessionToken"),
    (SessionTokenHashValidationError, "SessionTokenHash"),
    (SessionValidationError, "Session"),
    (KdfConfigurationValidationError, "KdfConfiguration"),
    (AggregateVersionValidationError, "AggregateVersion"),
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

    def test_an_invalid_session_is_an_authentication_failure(self) -> None:
        assert issubclass(InvalidSessionError, AuthenticationError)


class TestValidationErrorMessages:
    @pytest.mark.parametrize(
        ("error", "rejected_object"),
        _VALIDATION_ERRORS,
    )
    def test_a_validation_error_names_the_object_it_rejects(
        self, error: Callable[[str], DomainValidationError], rejected_object: str
    ) -> None:
        """The exception handlers send the message of a validation error to clients."""
        assert error("must be valid.").message == (
            f"Validation failed for {rejected_object}: must be valid."
        )

    def test_no_validation_error_escapes_the_test_of_the_names(self) -> None:
        """A new validation error must be added to the list above."""
        defined = {
            error
            for error in DomainValidationError.__subclasses__()
            if error.__module__.startswith("babylon.")
        }

        tested: set[object] = {error for error, _ in _VALIDATION_ERRORS}
        assert tested == defined


class TestErrorCodes:
    @pytest.mark.parametrize(
        ("error", "expected_code"),
        [
            (InvalidCredentialsError, "INVALID_CREDENTIALS"),
            (InvalidSessionError, "INVALID_SESSION"),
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

    def test_an_error_without_a_code_cannot_be_defined(self) -> None:
        with pytest.raises(MissingErrorCodeError, match="must declare a code"):

            class _CodelessError(NotFoundError):
                pass

    def test_an_error_inherits_the_code_of_its_parent(self) -> None:
        class _InheritingError(DomainValidationError):
            pass

        assert _InheritingError.code == DomainValidationError.code


class TestRootDeclaration:
    def test_an_error_cannot_derive_from_the_base_instead_of_a_root(self) -> None:
        with pytest.raises(ErrorWithoutRootError, match="must derive from a root"):

            class _RootlessError(DomainError):
                code = "ROOTLESS"

    def test_an_error_cannot_skip_the_check_by_also_deriving_from_the_base(
        self,
    ) -> None:
        with pytest.raises(ErrorWithoutRootError, match="must derive from a root"):

            class _MultiplyDerivedError(NotFoundError, DomainError):
                code = "MULTIPLY_DERIVED"

    def test_a_root_is_declared_with_a_class_keyword_and_needs_no_code(self) -> None:
        class _DeclaredRootError(DomainError, root=True):
            pass

        assert issubclass(_DeclaredRootError, DomainError)
        assert not hasattr(_DeclaredRootError, "code")

    def test_a_root_does_not_make_its_subclasses_roots(self) -> None:
        class _AnotherRootError(DomainError, root=True):
            pass

        with pytest.raises(MissingErrorCodeError):

            class _CodelessChildError(_AnotherRootError):
                pass
