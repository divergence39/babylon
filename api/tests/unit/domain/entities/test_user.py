import base64
import uuid
from typing import Any

import pytest

from babylon.auth.domain.entities import User
from babylon.auth.domain.exceptions import InvalidCredentialsError, UserValidationError
from babylon.auth.domain.value_objects import (
    AggregateVersion,
    AuthenticationVerifier,
    KdfConfiguration,
    MasterPasswordSalt,
    UserId,
    UsernameHash,
    UsernameIndex,
)

USER_ID = UserId(uuid.UUID("019b76da-a800-7000-8000-000000000001"))
OTHER_USER_ID = UserId(uuid.UUID("019b76da-a800-7000-8000-000000000002"))
VERSION = AggregateVersion(1)
USERNAME_INDEX = UsernameIndex("MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8=")
OTHER_USERNAME_INDEX = UsernameIndex("ziciPa56GT7tKXHt5xua255MCsQAAjsFQEQFfWcZyUU=")
SALT = MasterPasswordSalt(base64.b64encode(b"a" * 32).decode())
OTHER_SALT = MasterPasswordSalt(base64.b64encode(b"b" * 32).decode())
VERIFIER = AuthenticationVerifier("A" * 43 + "=")
OTHER_VERIFIER = AuthenticationVerifier("B" * 42 + "A=")
WRONG_VERIFIER = AuthenticationVerifier("C" * 42 + "A=")
KDF_CONFIGURATION = KdfConfiguration("argon2id", 65536, 3, 4)
OTHER_KDF_CONFIGURATION = KdfConfiguration("argon2id", 131072, 4, 4)
# Typed as Any because the type checker would reject it where it is used.
WRONG_TYPE_VALUE: Any = "value-of-the-wrong-type"


def _user(
    id: UserId = USER_ID,
    version: AggregateVersion = VERSION,
    username_index: UsernameIndex = USERNAME_INDEX,
    salt: MasterPasswordSalt = SALT,
    authentication_verifier: AuthenticationVerifier = VERIFIER,
    kdf_configuration: KdfConfiguration = KDF_CONFIGURATION,
) -> User:
    return User(
        id=id,
        version=version,
        username_index=username_index,
        salt=salt,
        authentication_verifier=authentication_verifier,
        kdf_configuration=kdf_configuration,
    )


class TestUserCreation:
    def test_a_user_exposes_the_values_it_was_built_with(self) -> None:
        user = User(
            id=USER_ID,
            version=VERSION,
            username_index=USERNAME_INDEX,
            salt=SALT,
            authentication_verifier=VERIFIER,
            kdf_configuration=KDF_CONFIGURATION,
        )

        assert user.id == USER_ID
        assert user.version == VERSION
        assert user.username_index == USERNAME_INDEX
        assert user.salt == SALT
        assert user.authentication_verifier == VERIFIER
        assert user.kdf_configuration == KDF_CONFIGURATION

    def test_the_original_version_is_the_version_the_user_was_built_with(self) -> None:
        user = _user(version=AggregateVersion(5))

        assert user.original_version == AggregateVersion(5)

    def test_an_id_of_the_wrong_type_is_rejected(self) -> None:
        with pytest.raises(UserValidationError, match="id must be a UserId"):
            _user(id=WRONG_TYPE_VALUE)

    def test_a_version_of_the_wrong_type_is_rejected(self) -> None:
        with pytest.raises(
            UserValidationError, match="version must be an AggregateVersion"
        ):
            _user(version=WRONG_TYPE_VALUE)

    def test_a_username_index_of_the_wrong_type_is_rejected(self) -> None:
        with pytest.raises(
            UserValidationError, match="username index must be a UsernameIndex"
        ):
            _user(username_index=WRONG_TYPE_VALUE)

    def test_the_lookup_value_is_rejected_in_place_of_the_username_index(self) -> None:
        """The lookup value sent by the client must never be stored (ADR-009)."""
        lookup_value: Any = UsernameHash("MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8=")

        with pytest.raises(
            UserValidationError, match="username index must be a UsernameIndex"
        ):
            _user(username_index=lookup_value)


class TestUserCredentialRotation:
    def test_a_rotation_replaces_the_credentials_and_advances_the_version(self) -> None:
        user = _user(version=AggregateVersion(1))

        user.rotate_credentials(
            current_authentication_verifier=user.authentication_verifier,
            new_salt=OTHER_SALT,
            new_authentication_verifier=OTHER_VERIFIER,
            new_kdf_configuration=OTHER_KDF_CONFIGURATION,
        )

        assert user.salt == OTHER_SALT
        assert user.authentication_verifier == OTHER_VERIFIER
        assert user.kdf_configuration == OTHER_KDF_CONFIGURATION
        assert user.version == AggregateVersion(2)

    def test_a_rotation_does_not_advance_the_original_version(self) -> None:
        user = _user(version=AggregateVersion(1), authentication_verifier=VERIFIER)

        user.rotate_credentials(
            current_authentication_verifier=VERIFIER,
            new_salt=user.salt,
            new_authentication_verifier=OTHER_VERIFIER,
            new_kdf_configuration=user.kdf_configuration,
        )
        user.rotate_credentials(
            current_authentication_verifier=OTHER_VERIFIER,
            new_salt=user.salt,
            new_authentication_verifier=VERIFIER,
            new_kdf_configuration=user.kdf_configuration,
        )

        assert user.version == AggregateVersion(3)
        assert user.original_version == AggregateVersion(1)

    def test_a_new_salt_of_the_wrong_type_is_rejected(self) -> None:
        user = _user()

        with pytest.raises(
            UserValidationError, match="salt must be a MasterPasswordSalt"
        ):
            user.rotate_credentials(
                current_authentication_verifier=user.authentication_verifier,
                new_salt=WRONG_TYPE_VALUE,
                new_authentication_verifier=OTHER_VERIFIER,
                new_kdf_configuration=OTHER_KDF_CONFIGURATION,
            )

    def test_a_rotation_with_a_wrong_current_verifier_is_rejected(self) -> None:
        user = _user()

        with pytest.raises(InvalidCredentialsError):
            user.rotate_credentials(
                current_authentication_verifier=WRONG_VERIFIER,
                new_salt=OTHER_SALT,
                new_authentication_verifier=OTHER_VERIFIER,
                new_kdf_configuration=OTHER_KDF_CONFIGURATION,
            )


class TestUserIdentity:
    def test_users_with_the_same_id_are_the_same_entity(self) -> None:
        first = _user(id=USER_ID, username_index=USERNAME_INDEX)
        second = _user(id=USER_ID, username_index=OTHER_USERNAME_INDEX)

        assert first == second

    def test_users_with_different_ids_are_different_entities(self) -> None:
        assert _user(id=USER_ID) != _user(id=OTHER_USER_ID)
