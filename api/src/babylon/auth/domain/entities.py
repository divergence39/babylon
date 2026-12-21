"""Domain entities: the User aggregate root and the Session of a login."""

from datetime import datetime, timedelta
from typing import Any, Final, Self

from babylon.auth.domain.exceptions import (
    InvalidCredentialsError,
    InvalidSessionError,
    SessionValidationError,
    UserValidationError,
)
from babylon.auth.domain.value_objects import (
    AggregateVersion,
    AuthenticationVerifier,
    KdfConfiguration,
    MasterPasswordSalt,
    SessionTokenHash,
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
_HASH_TYPE_ERROR: Final[str] = "token_hash must be a SessionTokenHash"
_USER_ID_TYPE_ERROR: Final[str] = "user_id must be a UserId"
_NOT_A_DATETIME_ERROR: Final[str] = "{name} must be a datetime"
_NAIVE_DATETIME_ERROR: Final[str] = "{name} must be timezone-aware"
_LAST_USE_BEFORE_ISSUE_ERROR: Final[str] = "last_used_at must not precede issued_at"
_USE_IN_THE_PAST_ERROR: Final[str] = "now must not precede the last use"

# Session lifetime policy (cryptographic specification, section 5.3). A session is
# valid only while both limits hold.
SESSION_IDLE_TIMEOUT: Final[timedelta] = timedelta(minutes=15)
SESSION_ABSOLUTE_LIFETIME: Final[timedelta] = timedelta(hours=4)
# The idle timeout runs from the last *recorded* use, which is recorded at most once
# per interval, so a session may expire up to one interval early.
SESSION_USE_RECORDING_INTERVAL: Final[timedelta] = timedelta(minutes=1)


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


def _ensure_aware_datetime(value: object, name: str) -> None:
    if not isinstance(value, datetime):
        raise SessionValidationError(_NOT_A_DATETIME_ERROR.format(name=name))
    if value.tzinfo is None or value.utcoffset() is None:
        raise SessionValidationError(_NAIVE_DATETIME_ERROR.format(name=name))


class Session:
    """Login session identified by the hash of its token (ADR-011).

    The session is valid only within the idle and absolute limits above. The
    entity holds no clock: callers pass the current time, which keeps the rules
    deterministic.

    Attributes:
        token_hash (SessionTokenHash): The hash of the session token, which is
            the session's identity.
        user_id (UserId): The user the session belongs to.
        issued_at (datetime): When the session was opened (timezone-aware).
        last_used_at (datetime): When the session was last recorded as used
            (timezone-aware).
    """

    def __init__(
        self,
        token_hash: SessionTokenHash,
        user_id: UserId,
        issued_at: datetime,
        last_used_at: datetime,
    ) -> None:
        if not isinstance(token_hash, SessionTokenHash):
            raise SessionValidationError(_HASH_TYPE_ERROR)
        if not isinstance(user_id, UserId):
            raise SessionValidationError(_USER_ID_TYPE_ERROR)
        _ensure_aware_datetime(issued_at, "issued_at")
        _ensure_aware_datetime(last_used_at, "last_used_at")
        if last_used_at < issued_at:
            raise SessionValidationError(_LAST_USE_BEFORE_ISSUE_ERROR)

        self._token_hash = token_hash
        self._user_id = user_id
        self._issued_at = issued_at
        self._last_used_at = last_used_at

    @classmethod
    def open(cls, token_hash: SessionTokenHash, user_id: UserId, now: datetime) -> Self:
        """Open a new session, issued and last used at the given time.

        The constructor stays for rebuilding stored sessions.

        Args:
            token_hash (SessionTokenHash): The hash of the new session's token.
            user_id (UserId): The user the session belongs to.
            now (datetime): The current time (timezone-aware).

        Returns:
            Session: The new session.

        Raises:
            SessionValidationError: If an argument has the wrong type or now is
                not a timezone-aware datetime.
        """
        return cls(token_hash, user_id, issued_at=now, last_used_at=now)

    @property
    def token_hash(self) -> SessionTokenHash:
        """The hash of the session token, which is the session's identity."""
        return self._token_hash

    @property
    def user_id(self) -> UserId:
        """The user the session belongs to."""
        return self._user_id

    @property
    def issued_at(self) -> datetime:
        """When the session was opened."""
        return self._issued_at

    @property
    def last_used_at(self) -> datetime:
        """When the session was last recorded as used."""
        return self._last_used_at

    def is_expired(self, now: datetime) -> bool:
        """Tell whether the session may no longer authenticate requests.

        Args:
            now (datetime): The current time (timezone-aware).

        Returns:
            bool: True once the idle timeout or the absolute lifetime is reached.

        Raises:
            SessionValidationError: If now is not a timezone-aware datetime.
        """
        _ensure_aware_datetime(now, "now")
        return (
            now - self._last_used_at >= SESSION_IDLE_TIMEOUT
            or now - self._issued_at >= SESSION_ABSOLUTE_LIFETIME
        )

    def is_use_recording_due(self, now: datetime) -> bool:
        """Tell whether a new use should be recorded.

        Args:
            now (datetime): The current time (timezone-aware).

        Returns:
            bool: True once the recording interval has passed since the last use.

        Raises:
            SessionValidationError: If now is not a timezone-aware datetime.
        """
        _ensure_aware_datetime(now, "now")
        return now - self._last_used_at >= SESSION_USE_RECORDING_INTERVAL

    def record_use(self, now: datetime) -> None:
        """Record that the session was used, which postpones the idle timeout.

        Args:
            now (datetime): The time of the use (timezone-aware).

        Raises:
            SessionValidationError: If now is not timezone-aware or precedes the
                last recorded use.
            InvalidSessionError: If the session is already expired at now: an
                expired session cannot be revived.
        """
        _ensure_aware_datetime(now, "now")
        if now < self._last_used_at:
            raise SessionValidationError(_USE_IN_THE_PAST_ERROR)
        if self.is_expired(now):
            raise InvalidSessionError()
        self._last_used_at = now

    def __eq__(self, other: Any) -> bool:
        """Compare sessions by entity identity only.

        Args:
            other (Any): The other object to compare against.

        Returns:
            bool: True if other is a Session with the same token hash.
        """
        if not isinstance(other, Session):
            return False
        return self.token_hash == other.token_hash

    def __hash__(self) -> int:
        """Return a stable hash based on session identity.

        Returns:
            int: The hash value of the session's token hash.
        """
        return hash(self.token_hash)
