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


class TestErrorMessages:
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

    def test_already_exists_message_carries_no_username_derived_value(self) -> None:
        assert str(UserAlreadyExistsError()) == (
            "User with the given username already exists."
        )


class TestErrorCodes:
    @pytest.mark.parametrize(
        ("error", "expected_code"),
        [
            (InvalidCredentialsError, "INVALID_CREDENTIALS"),
            (InvalidSessionError, "INVALID_SESSION"),
            (UserAlreadyExistsError, "USER_ALREADY_EXISTS"),
            (UserConcurrencyError, "USER_CONCURRENT_MODIFICATION"),
            (DomainValidationError, "VALIDATION_ERROR"),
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


class TestRootDeclaration:
    def test_an_error_cannot_derive_from_the_base_instead_of_a_root(self) -> None:
        with pytest.raises(ErrorWithoutRootError, match="must derive from a root"):

            class _RootlessError(DomainError):
                code = "ROOTLESS"

    def test_a_root_does_not_make_its_subclasses_roots(self) -> None:
        class _AnotherRootError(DomainError, root=True):
            pass

        with pytest.raises(MissingErrorCodeError):

            class _CodelessChildError(_AnotherRootError):
                pass
