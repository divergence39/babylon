"""Domain-level exceptions of the authentication context."""

from babylon.shared.domain.exceptions import (
    AuthenticationError,
    ConflictError,
    DomainValidationError,
)


class InvalidCredentialsError(AuthenticationError):
    """Raised when authentication fails due to incorrect username or password."""

    code = "INVALID_CREDENTIALS"

    def __init__(self) -> None:
        super().__init__("Invalid username or password.")


class InvalidSessionError(AuthenticationError):
    """Raised when a request carries no valid session.

    One error covers every cause (missing, malformed, unknown, expired or revoked
    token): telling them apart would let a caller probe the session store.
    """

    code = "INVALID_SESSION"

    def __init__(self) -> None:
        # No token, hash or user id: exception messages reach logs and tracebacks.
        super().__init__("Authentication required or session expired.")


class UserValidationError(DomainValidationError):
    """Raised when a User entity is given an invalid value."""

    def __init__(self, reason: str) -> None:
        super().__init__("User", reason)


class UserIdValidationError(DomainValidationError):
    """Raised when a UserId value object is given an invalid value."""

    def __init__(self, reason: str) -> None:
        super().__init__("UserId", reason)


class UsernameHashValidationError(DomainValidationError):
    """Raised when a UsernameHash value object is given an invalid value."""

    def __init__(self, reason: str) -> None:
        super().__init__("UsernameHash", reason)


class UsernameIndexValidationError(DomainValidationError):
    """Raised when a UsernameIndex value object is given an invalid value."""

    def __init__(self, reason: str) -> None:
        super().__init__("UsernameIndex", reason)


class MasterPasswordSaltValidationError(DomainValidationError):
    """Raised when a MasterPasswordSalt value object is given an invalid value."""

    def __init__(self, reason: str) -> None:
        super().__init__("MasterPasswordSalt", reason)


class AuthenticationKeyValidationError(DomainValidationError):
    """Raised when an AuthenticationKey value object is given an invalid value."""

    def __init__(self, reason: str) -> None:
        super().__init__("AuthenticationKey", reason)


class AuthenticationVerifierValidationError(DomainValidationError):
    """Raised when an AuthenticationVerifier value object is given an invalid value."""

    def __init__(self, reason: str) -> None:
        super().__init__("AuthenticationVerifier", reason)


class SessionTokenValidationError(DomainValidationError):
    """Raised when a SessionToken value object is given an invalid value."""

    def __init__(self, reason: str) -> None:
        super().__init__("SessionToken", reason)


class SessionTokenHashValidationError(DomainValidationError):
    """Raised when a SessionTokenHash value object is given an invalid value."""

    def __init__(self, reason: str) -> None:
        super().__init__("SessionTokenHash", reason)


class SessionValidationError(DomainValidationError):
    """Raised when a Session entity is given an invalid value."""

    def __init__(self, reason: str) -> None:
        super().__init__("Session", reason)


class KdfConfigurationValidationError(DomainValidationError):
    """Raised when a KdfConfiguration value object is given an invalid value."""

    def __init__(self, reason: str) -> None:
        super().__init__("KdfConfiguration", reason)


class AggregateVersionValidationError(DomainValidationError):
    """Raised when an AggregateVersion value object is given an invalid value."""

    def __init__(self, reason: str) -> None:
        super().__init__("AggregateVersion", reason)


class UserAlreadyExistsError(ConflictError):
    """Raised when attempting to register a user with an already taken username."""

    code = "USER_ALREADY_EXISTS"

    def __init__(self) -> None:
        # The username-derived value stays out of the message: exception messages
        # reach logs and tracebacks.
        super().__init__("User with the given username already exists.")


class UserConcurrencyError(ConflictError):
    """Raised when a user update conflicts with a concurrent write."""

    code = "USER_CONCURRENT_MODIFICATION"

    def __init__(self, user_id: str) -> None:
        self.user_id = user_id
        super().__init__(f"User '{user_id}' was updated concurrently.")
