"""Application-level exceptions of the authentication context."""

from babylon.shared.domain.exceptions import NotFoundError


class UserNotFoundError(NotFoundError):
    """Raised when attempting to operate on a user ID that does not exist."""

    code = "USER_NOT_FOUND"

    def __init__(self, user_id: str) -> None:
        self.user_id = user_id
        super().__init__(f"User with ID '{user_id}' not found.")
