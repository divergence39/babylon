from babylon.auth.application.exceptions import UserNotFoundError


class TestUserNotFoundError:
    def test_its_code_is_a_stable_identifier(self) -> None:
        assert UserNotFoundError.code == "USER_NOT_FOUND"
