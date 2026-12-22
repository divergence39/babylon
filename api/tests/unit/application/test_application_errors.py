from babylon.auth.application.exceptions import UserNotFoundError
from babylon.shared.domain.exceptions import NotFoundError


class TestUserNotFoundError:
    def test_a_missing_user_is_a_not_found_error(self) -> None:
        assert issubclass(UserNotFoundError, NotFoundError)

    def test_its_code_is_a_stable_identifier(self) -> None:
        assert UserNotFoundError.code == "USER_NOT_FOUND"

    def test_its_message_names_the_user_for_diagnosis(self) -> None:
        error = UserNotFoundError("user-1")

        assert error.user_id == "user-1"
        assert "user-1" in str(error)
