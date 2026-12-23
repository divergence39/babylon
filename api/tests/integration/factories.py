"""Builders and constant data for integration tests."""

from __future__ import annotations

import base64
import hashlib
import secrets
from datetime import UTC, datetime
from uuid import UUID

from babylon.auth.domain.entities import Session, User
from babylon.auth.domain.value_objects import (
    AggregateVersion,
    AuthenticationKey,
    AuthenticationVerifier,
    KdfConfiguration,
    MasterPasswordSalt,
    SessionTokenHash,
    UserId,
    UsernameHash,
    UsernameIndex,
)
from babylon.auth.infrastructure.crypto.hmac_authentication_verifier_deriver import (
    HmacAuthenticationVerifierDeriver,
)
from babylon.auth.infrastructure.crypto.hmac_username_indexer import HmacUsernameIndexer

# The API under test must use the same peppers, or no factory-built user can log in.
TEST_AUTH_PEPPER = b"p" * 32
TEST_USERNAME_PEPPER = b"u" * 32
DEFAULT_AUTHENTICATION_KEY = base64.b64encode(b"K" * 32).decode()
NEW_AUTHENTICATION_KEY = base64.b64encode(b"N" * 32).decode()
NEW_SALT = base64.b64encode(b"T" * 32).decode()
# What the client of the user stored by a fixture sends to be found.
EXISTING_USER_LOOKUP_VALUE = "ziciPa56GT7tKXHt5xua255MCsQAAjsFQEQFfWcZyUU="
# For a second user, stored next to one with the default id.
OTHER_USER_ID = "018e6c4e-5e13-7fa3-aecd-8c4cc87ed166"
OTHER_USERNAME_INDEX = "T09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT08="
# A malformed digest that fits its column: a valid one followed by a newline would not.
NEWLINE_IN_PLACE_OF_PADDING = base64.b64encode(b"B" * 32).decode()[:-1] + "\n"

_DEFAULT_USER_ID = "018e6c4e-5e13-7fa3-aecd-8c4cc87ed165"
_DEFAULT_USERNAME_INDEX = "MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8="
_DEFAULT_SALT = base64.b64encode(b"A" * 32).decode()
_DEFAULT_KDF_CONFIGURATION = KdfConfiguration(
    algorithm="argon2id", memory_kb=65536, iterations=3, parallelism=4
)


def derive_test_verifier(authentication_key: str) -> AuthenticationVerifier:
    """Derive the verifier the API under test stores for an Authentication Key."""
    deriver = HmacAuthenticationVerifierDeriver(pepper=TEST_AUTH_PEPPER)
    return deriver.derive_verifier(AuthenticationKey(authentication_key))


def compute_test_username_index(lookup_value: str) -> UsernameIndex:
    """Compute the index the API under test stores for a lookup value."""
    indexer = HmacUsernameIndexer(pepper=TEST_USERNAME_PEPPER)
    return indexer.compute_index(UsernameHash(lookup_value))


class UserFactory:
    """Build User aggregates for integration tests."""

    @classmethod
    def build(
        cls,
        *,
        user_id: str | UserId | None = None,
        version: int = 1,
        username_index: str | UsernameIndex = _DEFAULT_USERNAME_INDEX,
        authentication_key: str = DEFAULT_AUTHENTICATION_KEY,
        kdf_configuration: KdfConfiguration = _DEFAULT_KDF_CONFIGURATION,
    ) -> User:
        """Build a user who logs in with ``authentication_key``."""
        if not isinstance(user_id, UserId):
            user_id = UserId(UUID(user_id or _DEFAULT_USER_ID))
        if isinstance(username_index, str):
            username_index = UsernameIndex(username_index)
        return User(
            id=user_id,
            version=AggregateVersion(version),
            username_index=username_index,
            salt=MasterPasswordSalt(_DEFAULT_SALT),
            authentication_verifier=derive_test_verifier(authentication_key),
            kdf_configuration=kdf_configuration,
        )


class SessionFactory:
    """Build Session entities for integration tests.

    Every session gets a random token hash, so sessions built without an explicit
    one never collide.
    """

    DEFAULT_ISSUED_AT = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)

    @classmethod
    def build(
        cls,
        *,
        user_id: UserId,
        token_hash: SessionTokenHash | None = None,
        issued_at: datetime = DEFAULT_ISSUED_AT,
        last_used_at: datetime | None = None,
    ) -> Session:
        """Build a session of the user, last used at its issue unless told otherwise."""
        return Session(
            token_hash=token_hash or cls.build_token_hash(),
            user_id=user_id,
            issued_at=issued_at,
            last_used_at=issued_at if last_used_at is None else last_used_at,
        )

    @staticmethod
    def build_token_hash() -> SessionTokenHash:
        digest = hashlib.sha256(secrets.token_bytes(32)).digest()
        return SessionTokenHash(base64.b64encode(digest).decode())


def sensitive_values(user: User) -> tuple[str, ...]:
    """Return the stored values of a user that must never reach logs or messages."""
    return (
        user.authentication_verifier.value,
        user.username_index.value,
        user.salt.value,
    )
