"""User aggregate root entity for account-level domain operations."""

from typing import Any, Final

from babylon.auth.domain.exceptions import InvalidCredentialsError, UserValidationError
from babylon.auth.domain.value_objects import (
    AggregateVersion,
    AuthenticationVerifier,
    KdfConfiguration,
    MasterPasswordSalt,
    UserId,
    UsernameIndex,
)

_ID_TYPE_ERROR: Final[str] = "id must be a UserId"
_VERSION_TYPE_ERROR: Final[str] = "version must be an AggregateVersion"
_USERNAME_INDEX_TYPE_ERROR: Final[str] = "username index must be a UsernameIndex"
_SALT_TYPE_ERROR: Final[str] = "salt must be a MasterPasswordSalt"
_VERIFIER_TYPE_ERROR: Final[str] = (
    "the authentication verifier must be an AuthenticationVerifier"
)
_KDF_CONFIGURATION_TYPE_ERROR: Final[str] = (
    "kdf_configuration must be a KdfConfiguration"
)


class User:
    """Registered user aggregate identified by immutable entity identity.

    Attributes:
        id (UserId): The user's unique identity.
        version (AggregateVersion): The optimistic concurrency version.
        original_version (AggregateVersion): The version the user was built with.
        username_index (UsernameIndex): The keyed blind index of the username.
        salt (MasterPasswordSalt): The persisted salt for master-password derivation.
        authentication_verifier (AuthenticationVerifier): The stored verifier of the
            user's Authentication Key.
        kdf_configuration (KdfConfiguration): The active Argon2id configuration.
    """

    def __init__(
        self,
        id: UserId,
        version: AggregateVersion,
        username_index: UsernameIndex,
        salt: MasterPasswordSalt,
        authentication_verifier: AuthenticationVerifier,
        kdf_configuration: KdfConfiguration,
    ) -> None:
        if not isinstance(id, UserId):
            raise UserValidationError(_ID_TYPE_ERROR)
        if not isinstance(version, AggregateVersion):
            raise UserValidationError(_VERSION_TYPE_ERROR)
        if not isinstance(username_index, UsernameIndex):
            raise UserValidationError(_USERNAME_INDEX_TYPE_ERROR)
        if not isinstance(salt, MasterPasswordSalt):
            raise UserValidationError(_SALT_TYPE_ERROR)
        if not isinstance(authentication_verifier, AuthenticationVerifier):
            raise UserValidationError(_VERIFIER_TYPE_ERROR)
        if not isinstance(kdf_configuration, KdfConfiguration):
            raise UserValidationError(_KDF_CONFIGURATION_TYPE_ERROR)

        self._id = id
        self._version = version
        self._original_version = version
        self._username_index = username_index
        self._salt = salt
        self._authentication_verifier = authentication_verifier
        self._kdf_configuration = kdf_configuration

    @property
    def id(self) -> UserId:
        """The user's unique identity."""
        return self._id

    @property
    def version(self) -> AggregateVersion:
        """The optimistic concurrency version."""
        return self._version

    @property
    def original_version(self) -> AggregateVersion:
        """The version the user was built with, before any change made since.

        A repository checks the stored version against it to detect concurrent
        writes, however many times the version was bumped in between. Saving
        does not advance it: an instance supports a single load-change-save
        cycle, so reload the user before saving it again.
        """
        return self._original_version

    @property
    def username_index(self) -> UsernameIndex:
        """The keyed blind index of the username."""
        return self._username_index

    @property
    def salt(self) -> MasterPasswordSalt:
        """The persisted salt for master-password derivation."""
        return self._salt

    @property
    def authentication_verifier(self) -> AuthenticationVerifier:
        """The stored verifier of the user's Authentication Key."""
        return self._authentication_verifier

    @property
    def kdf_configuration(self) -> KdfConfiguration:
        """The active Argon2id configuration."""
        return self._kdf_configuration

    def rotate_credentials(
        self,
        current_authentication_verifier: AuthenticationVerifier,
        new_salt: MasterPasswordSalt,
        new_authentication_verifier: AuthenticationVerifier,
        new_kdf_configuration: KdfConfiguration,
    ) -> None:
        """Rotate all credential-related attributes in a single state transition.

        This operation increments the aggregate version.

        Args:
            current_authentication_verifier (AuthenticationVerifier): The verifier
                of the Authentication Key presented by the client.
            new_salt (MasterPasswordSalt): The newly derived master password salt.
            new_authentication_verifier (AuthenticationVerifier): The verifier of
                the new Authentication Key.
            new_kdf_configuration (KdfConfiguration):
                The newly selected KDF configuration.

        Raises:
            InvalidCredentialsError: If the current verifier does not match the
                stored one.
        """
        if not isinstance(new_salt, MasterPasswordSalt):
            raise UserValidationError(_SALT_TYPE_ERROR)
        if not isinstance(new_authentication_verifier, AuthenticationVerifier):
            raise UserValidationError(_VERIFIER_TYPE_ERROR)
        if not isinstance(new_kdf_configuration, KdfConfiguration):
            raise UserValidationError(_KDF_CONFIGURATION_TYPE_ERROR)
        if not isinstance(current_authentication_verifier, AuthenticationVerifier):
            raise UserValidationError(_VERIFIER_TYPE_ERROR)

        if current_authentication_verifier != self._authentication_verifier:
            raise InvalidCredentialsError()

        self._salt = new_salt
        self._authentication_verifier = new_authentication_verifier
        self._kdf_configuration = new_kdf_configuration
        self._bump_version()

    def _bump_version(self) -> None:
        self._version = self._version.next_version()

    def __eq__(self, other: Any) -> bool:
        """Compare users by entity identity only.

        Args:
            other (Any): The other object to compare against.

        Returns:
            bool: True if other is a User with the same identity, otherwise False.
        """
        if not isinstance(other, User):
            return False
        return self.id == other.id

    def __hash__(self) -> int:
        """Return a stable hash based on user identity.

        Returns:
            int: The hash value of the user's ID.
        """
        return hash(self.id)
