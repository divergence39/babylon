"""Polyfactory-backed factories for integration tests."""

from __future__ import annotations

import base64
import hashlib
import secrets
from datetime import UTC, datetime
from typing import Any, TypeGuard
from uuid import UUID

from polyfactory.factories import BaseFactory, DataclassFactory
from polyfactory.field_meta import FieldMeta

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

_DEFAULT_USER_ID = UUID("018e6c4e-5e13-7fa3-aecd-8c4cc87ed165")
_DEFAULT_VERSION = AggregateVersion(1)
_DEFAULT_USERNAME_INDEX = "MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8="
_DEFAULT_SALT = base64.b64encode(b"A" * 32).decode()
_DEFAULT_KDF_CONFIGURATION = KdfConfiguration(
    algorithm="argon2id", memory_kb=65536, iterations=3, parallelism=4
)


class UserIdFactory(DataclassFactory[UserId]):
    """Build valid UserId value objects for tests."""

    value = _DEFAULT_USER_ID


class UsernameIndexFactory(DataclassFactory[UsernameIndex]):
    """Build valid UsernameIndex value objects for tests."""

    value = _DEFAULT_USERNAME_INDEX


class MasterPasswordSaltFactory(DataclassFactory[MasterPasswordSalt]):
    """Build valid MasterPasswordSalt value objects for tests."""

    value = _DEFAULT_SALT


def derive_test_verifier(authentication_key: str) -> AuthenticationVerifier:
    """Derive the verifier the API under test stores for an Authentication Key."""
    deriver = HmacAuthenticationVerifierDeriver(pepper=TEST_AUTH_PEPPER)
    return deriver.derive_verifier(AuthenticationKey(authentication_key))


def compute_test_username_index(lookup_value: str) -> UsernameIndex:
    """Compute the index the API under test stores for a lookup value."""
    indexer = HmacUsernameIndexer(pepper=TEST_USERNAME_PEPPER)
    return indexer.compute_index(UsernameHash(lookup_value))


class AuthenticationVerifierFactory(DataclassFactory[AuthenticationVerifier]):
    """Build the verifier of DEFAULT_AUTHENTICATION_KEY under TEST_AUTH_PEPPER."""

    value = derive_test_verifier(DEFAULT_AUTHENTICATION_KEY).value


class KdfConfigurationFactory(DataclassFactory[KdfConfiguration]):
    """Build valid KdfConfiguration value objects for tests."""

    algorithm = _DEFAULT_KDF_CONFIGURATION.algorithm
    memory_kb = _DEFAULT_KDF_CONFIGURATION.memory_kb
    iterations = _DEFAULT_KDF_CONFIGURATION.iterations
    parallelism = _DEFAULT_KDF_CONFIGURATION.parallelism


class AggregateVersionFactory(DataclassFactory[AggregateVersion]):
    """Build valid AggregateVersion value objects for tests."""

    value = _DEFAULT_VERSION.value


class UserFactory(BaseFactory[User]):
    """Build User aggregate roots for integration tests."""

    __model__ = User

    id = UserIdFactory
    version = AggregateVersionFactory
    username_index = UsernameIndexFactory
    salt = MasterPasswordSaltFactory
    authentication_verifier = AuthenticationVerifierFactory
    kdf_configuration = KdfConfigurationFactory

    @classmethod
    def is_supported_type(cls, value: Any) -> TypeGuard[type[User]]:
        """Return whether the provided type is supported by this factory."""
        return value is User

    @classmethod
    def get_model_fields(cls) -> list[FieldMeta]:
        """Describe the User fields used by the factory."""
        return [
            FieldMeta.from_type(annotation=UserId, name="id"),
            FieldMeta.from_type(annotation=AggregateVersion, name="version"),
            FieldMeta.from_type(annotation=UsernameIndex, name="username_index"),
            FieldMeta.from_type(annotation=MasterPasswordSalt, name="salt"),
            FieldMeta.from_type(
                annotation=AuthenticationVerifier, name="authentication_verifier"
            ),
            FieldMeta.from_type(annotation=KdfConfiguration, name="kdf_configuration"),
        ]

    @classmethod
    def build(
        cls,
        *,
        user_id: str | UUID | UserId | None = None,
        version: int | AggregateVersion | None = None,
        username_index: str | UsernameIndex | None = None,
        authentication_key: str | None = None,
        **kwargs: Any,
    ) -> User:
        """Build a User aggregate, accepting raw ID, version, and username overrides.

        ``authentication_key`` sets the verifier the API derives for that key, so
        the user can log in with it.
        """
        if user_id is not None:
            kwargs["id"] = (
                user_id
                if isinstance(user_id, UserId)
                else UserIdFactory.build(value=_normalize_uuid(user_id))
            )
        if version is not None:
            kwargs["version"] = (
                version
                if isinstance(version, AggregateVersion)
                else AggregateVersionFactory.build(value=version)
            )
        if username_index is not None:
            kwargs["username_index"] = (
                username_index
                if isinstance(username_index, UsernameIndex)
                else UsernameIndexFactory.build(value=username_index)
            )
        if authentication_key is not None:
            kwargs["authentication_verifier"] = derive_test_verifier(authentication_key)
        return super().build(**kwargs)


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
        """Build a random valid token hash."""
        digest = hashlib.sha256(secrets.token_bytes(32)).digest()
        return SessionTokenHash(base64.b64encode(digest).decode())


def sensitive_values(user: User) -> tuple[str, ...]:
    """Return the stored values of a user that must never reach logs or messages."""
    return (
        user.authentication_verifier.value,
        user.username_index.value,
        user.salt.value,
    )


def _normalize_uuid(value: str | UUID) -> UUID:
    if isinstance(value, UUID):
        return value
    return UUID(value)
