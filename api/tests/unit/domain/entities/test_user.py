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
OTHER_VERSION = AggregateVersion(2)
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
# Accepted by a user that _user() builds. Any lets a test replace one of them.
ROTATION_ARGUMENTS: dict[str, Any] = {
    "current_authentication_verifier": VERIFIER,
    "new_salt": OTHER_SALT,
    "new_authentication_verifier": OTHER_VERIFIER,
    "new_kdf_configuration": OTHER_KDF_CONFIGURATION,
}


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

    @pytest.mark.parametrize(
        ("argument", "reason"),
        [
            pytest.param("id", "id must be a UserId", id="id"),
            pytest.param(
                "version", "version must be an AggregateVersion", id="version"
            ),
            pytest.param(
                "username_index",
                "username index must be a UsernameIndex",
                id="username_index",
            ),
            pytest.param("salt", "salt must be a MasterPasswordSalt", id="salt"),
            pytest.param(
                "authentication_verifier",
                "the authentication verifier must be an AuthenticationVerifier",
                id="authentication_verifier",
            ),
            pytest.param(
                "kdf_configuration",
                "kdf_configuration must be a KdfConfiguration",
                id="kdf_configuration",
            ),
        ],
    )
    def test_an_argument_of_the_wrong_type_is_rejected(
        self, argument: str, reason: str
    ) -> None:
        with pytest.raises(
            UserValidationError, match=f"^Validation failed for User: {reason}$"
        ):
            _user(**{argument: WRONG_TYPE_VALUE})

    @pytest.mark.parametrize(
        "argument",
        [
            "id",
            "version",
            "username_index",
            "salt",
            "authentication_verifier",
            "kdf_configuration",
        ],
    )
    def test_a_type_error_does_not_contain_the_rejected_value(
        self, argument: str
    ) -> None:
        """The exception handlers send the message of a validation error to clients."""
        with pytest.raises(UserValidationError) as error:
            _user(**{argument: WRONG_TYPE_VALUE})

        assert WRONG_TYPE_VALUE not in str(error.value)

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

        # By position, as the use case calls it: the two verifiers have the same type,
        # so only this order tells them apart.
        user.rotate_credentials(
            VERIFIER, OTHER_SALT, OTHER_VERIFIER, OTHER_KDF_CONFIGURATION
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

    def test_a_rotation_with_a_wrong_current_verifier_is_rejected(self) -> None:
        user = _user()

        with pytest.raises(InvalidCredentialsError):
            user.rotate_credentials(
                current_authentication_verifier=WRONG_VERIFIER,
                new_salt=OTHER_SALT,
                new_authentication_verifier=OTHER_VERIFIER,
                new_kdf_configuration=OTHER_KDF_CONFIGURATION,
            )

    def test_a_rotation_with_a_wrong_current_verifier_leaves_the_user_unchanged(
        self,
    ) -> None:
        user = _user()

        with pytest.raises(InvalidCredentialsError):
            user.rotate_credentials(
                current_authentication_verifier=WRONG_VERIFIER,
                new_salt=OTHER_SALT,
                new_authentication_verifier=OTHER_VERIFIER,
                new_kdf_configuration=OTHER_KDF_CONFIGURATION,
            )

        assert user.salt == SALT
        assert user.authentication_verifier == VERIFIER
        assert user.kdf_configuration == KDF_CONFIGURATION
        assert user.version == VERSION

    @pytest.mark.parametrize(
        ("argument", "reason"),
        [
            pytest.param(
                "current_authentication_verifier",
                "the authentication verifier must be an AuthenticationVerifier",
                id="current_authentication_verifier",
            ),
            pytest.param(
                "new_salt", "salt must be a MasterPasswordSalt", id="new_salt"
            ),
            pytest.param(
                "new_authentication_verifier",
                "the authentication verifier must be an AuthenticationVerifier",
                id="new_authentication_verifier",
            ),
            pytest.param(
                "new_kdf_configuration",
                "kdf_configuration must be a KdfConfiguration",
                id="new_kdf_configuration",
            ),
        ],
    )
    def test_an_argument_of_the_wrong_type_is_rejected(
        self, argument: str, reason: str
    ) -> None:
        with pytest.raises(
            UserValidationError, match=f"^Validation failed for User: {reason}$"
        ):
            _user().rotate_credentials(**{
                **ROTATION_ARGUMENTS,
                argument: WRONG_TYPE_VALUE,
            })

    @pytest.mark.parametrize(
        "argument",
        [
            "current_authentication_verifier",
            "new_salt",
            "new_authentication_verifier",
            "new_kdf_configuration",
        ],
    )
    def test_a_rotation_with_an_argument_of_the_wrong_type_leaves_the_user_unchanged(
        self, argument: str
    ) -> None:
        user = _user()

        with pytest.raises(UserValidationError):
            user.rotate_credentials(**{
                **ROTATION_ARGUMENTS,
                argument: WRONG_TYPE_VALUE,
            })

        assert user.salt == SALT
        assert user.authentication_verifier == VERIFIER
        assert user.kdf_configuration == KDF_CONFIGURATION
        assert user.version == VERSION

    @pytest.mark.parametrize(
        "argument",
        [
            "current_authentication_verifier",
            "new_salt",
            "new_authentication_verifier",
            "new_kdf_configuration",
        ],
    )
    def test_a_type_error_does_not_contain_the_rejected_value(
        self, argument: str
    ) -> None:
        """The exception handlers send the message of a validation error to clients."""
        with pytest.raises(UserValidationError) as error:
            _user().rotate_credentials(**{
                **ROTATION_ARGUMENTS,
                argument: WRONG_TYPE_VALUE,
            })

        assert WRONG_TYPE_VALUE not in str(error.value)


class TestUserIdentity:
    def test_users_with_the_same_id_are_the_same_entity(self) -> None:
        """A user stays the same one when their credentials change."""
        # Equal ids, not the same object: a reloaded user gets a new one.
        first = _user(id=UserId(USER_ID.value))
        second = _user(
            id=USER_ID,
            version=OTHER_VERSION,
            username_index=OTHER_USERNAME_INDEX,
            salt=OTHER_SALT,
            authentication_verifier=OTHER_VERIFIER,
            kdf_configuration=OTHER_KDF_CONFIGURATION,
        )

        assert first == second
        assert hash(first) == hash(second)

    def test_users_with_different_ids_are_different_entities(self) -> None:
        assert _user(id=USER_ID) != _user(id=OTHER_USER_ID)


class TestUserRepresentation:
    def test_the_representation_of_a_user_does_not_show_a_confidential_value(
        self,
    ) -> None:
        """An entity may end up in a log or in a traceback."""
        user = _user()

        assert VERIFIER.value not in repr(user)
        assert VERIFIER.value not in str(user)
        assert USERNAME_INDEX.value not in repr(user)
        assert USERNAME_INDEX.value not in str(user)
