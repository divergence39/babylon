import pytest

from babylon.auth.domain.exceptions import (
    UserAlreadyExistsError,
    UserConcurrencyError,
)
from babylon.shared.domain.exceptions import ConflictError, DomainError, NotFoundError


class TestSemanticRoots:
    @pytest.mark.parametrize("root", [ConflictError, NotFoundError])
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
