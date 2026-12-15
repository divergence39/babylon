"""Domain-level exception hierarchy for business-rule validation failures."""

from babylon.shared.domain.exceptions import DomainValidationError


class InvalidCredentialsError(DomainValidationError):
    """Raised when authentication fails due to incorrect username or password."""

    def __init__(self) -> None:
        super().__init__("User", "Invalid username or password.")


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


class MasterPasswordSaltValidationError(DomainValidationError):
    """Raised when a MasterPasswordSalt value object is given an invalid value."""

    def __init__(self, reason: str) -> None:
        super().__init__("MasterPasswordSalt", reason)


class ServerAuthHashValidationError(DomainValidationError):
    """Raised when a ServerAuthHash value object is given an invalid value."""

    def __init__(self, reason: str) -> None:
        super().__init__("ServerAuthHash", reason)


class AuthenticationKeyValidationError(DomainValidationError):
    """Raised when an AuthenticationKey value object is given an invalid value."""

    def __init__(self, reason: str) -> None:
        super().__init__("AuthenticationKey", reason)


class AuthenticationVerifierValidationError(DomainValidationError):
    """Raised when an AuthenticationVerifier value object is given an invalid value."""

    def __init__(self, reason: str) -> None:
        super().__init__("AuthenticationVerifier", reason)


class KdfConfigurationValidationError(DomainValidationError):
    """Raised when a KdfConfiguration value object is given an invalid value."""

    def __init__(self, reason: str) -> None:
        super().__init__("KdfConfiguration", reason)


class AggregateVersionValidationError(DomainValidationError):
    """Raised when an AggregateVersion value object is given an invalid value."""

    def __init__(self, reason: str) -> None:
        super().__init__("AggregateVersion", reason)
