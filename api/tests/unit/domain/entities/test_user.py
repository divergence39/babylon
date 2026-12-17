import base64
import uuid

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


class TestUserEntity:
    @pytest.fixture
    def base_id(self) -> UserId:
        return UserId(uuid.uuid7())

    @pytest.fixture
    def valid_version(self) -> AggregateVersion:
        return AggregateVersion(1)

    @pytest.fixture
    def valid_username_index(self) -> UsernameIndex:
        return UsernameIndex("MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8=")

    @pytest.fixture
    def valid_salt(self) -> MasterPasswordSalt:
        return MasterPasswordSalt(base64.b64encode(b"a" * 32).decode())

    @pytest.fixture
    def valid_verifier(self) -> AuthenticationVerifier:
        return AuthenticationVerifier("A" * 43 + "=")

    @pytest.fixture
    def valid_kdf(self) -> KdfConfiguration:
        return KdfConfiguration("argon2id", 65536, 3, 4)

    # --- Tests ---

    def test_create_valid_user_entity(
        self,
        base_id: UserId,
        valid_version: AggregateVersion,
        valid_username_index: UsernameIndex,
        valid_salt: MasterPasswordSalt,
        valid_verifier: AuthenticationVerifier,
        valid_kdf: KdfConfiguration,
    ) -> None:
        """Ensure entity creation wires value objects correctly."""
        user = User(
            id=base_id,
            version=valid_version,
            username_index=valid_username_index,
            salt=valid_salt,
            authentication_verifier=valid_verifier,
            kdf_configuration=valid_kdf,
        )

        assert user.id == base_id
        assert user.version == valid_version
        assert user.username_index == valid_username_index
        assert user.kdf_configuration == valid_kdf
        assert user.salt == valid_salt
        assert user.authentication_verifier == valid_verifier

    def test_entities_are_compared_by_identity_only(
        self,
        base_id: UserId,
        valid_version: AggregateVersion,
        valid_username_index: UsernameIndex,
        valid_salt: MasterPasswordSalt,
        valid_verifier: AuthenticationVerifier,
        valid_kdf: KdfConfiguration,
    ) -> None:
        """DDD Rule: Two entities with the same ID are the exact same entity,
        even if their attributes differ (e.g., the user changed their username_index).
        """
        user_1 = User(
            id=base_id,
            version=valid_version,
            username_index=valid_username_index,
            salt=valid_salt,
            authentication_verifier=valid_verifier,
            kdf_configuration=valid_kdf,
        )

        user_2 = User(
            id=base_id,  # SAME ID
            version=valid_version,
            username_index=UsernameIndex(
                "ziciPa56GT7tKXHt5xua255MCsQAAjsFQEQFfWcZyUU="
            ),
            salt=valid_salt,
            authentication_verifier=valid_verifier,
            kdf_configuration=valid_kdf,
        )

        assert user_1 == user_2

    def test_entities_with_different_ids_are_not_equal(
        self,
        valid_version: AggregateVersion,
        valid_username_index: UsernameIndex,
        valid_salt: MasterPasswordSalt,
        valid_verifier: AuthenticationVerifier,
        valid_kdf: KdfConfiguration,
    ) -> None:
        user_1 = User(
            id=UserId(uuid.uuid7()),
            version=valid_version,
            username_index=valid_username_index,
            salt=valid_salt,
            authentication_verifier=valid_verifier,
            kdf_configuration=valid_kdf,
        )

        user_2 = User(
            id=UserId(uuid.uuid7()),  # DIFFERENT ID
            version=valid_version,
            username_index=valid_username_index,  # SAME username_index
            salt=valid_salt,
            authentication_verifier=valid_verifier,
            kdf_configuration=valid_kdf,
        )

        assert user_1 != user_2

    def test_rotate_authentication_credentials(
        self,
        base_id: UserId,
        valid_version: AggregateVersion,
        valid_username_index: UsernameIndex,
        valid_salt: MasterPasswordSalt,
        valid_verifier: AuthenticationVerifier,
        valid_kdf: KdfConfiguration,
    ) -> None:
        """Tests domain behavior. A password change requires updating the salt,
        hash, and potentially the KDF config all at once.
        """
        user = User(
            id=base_id,
            version=valid_version,
            username_index=valid_username_index,
            salt=valid_salt,
            authentication_verifier=valid_verifier,
            kdf_configuration=valid_kdf,
        )

        new_salt = MasterPasswordSalt(base64.b64encode(b"b" * 32).decode())
        new_verifier = AuthenticationVerifier("B" * 42 + "A=")
        new_kdf = KdfConfiguration("argon2id", 131072, 4, 4)

        user.rotate_credentials(valid_verifier, new_salt, new_verifier, new_kdf)

        assert user.salt == new_salt
        assert user.authentication_verifier == new_verifier
        assert user.kdf_configuration == new_kdf
        assert user.version == valid_version.next_version()

    def test_original_version_is_the_version_the_user_was_built_with(
        self,
        base_id: UserId,
        valid_username_index: UsernameIndex,
        valid_salt: MasterPasswordSalt,
        valid_verifier: AuthenticationVerifier,
        valid_kdf: KdfConfiguration,
    ) -> None:
        user = User(
            id=base_id,
            version=AggregateVersion(5),
            username_index=valid_username_index,
            salt=valid_salt,
            authentication_verifier=valid_verifier,
            kdf_configuration=valid_kdf,
        )

        assert user.original_version == AggregateVersion(5)

    def test_original_version_is_not_advanced_by_state_transitions(
        self,
        base_id: UserId,
        valid_version: AggregateVersion,
        valid_username_index: UsernameIndex,
        valid_salt: MasterPasswordSalt,
        valid_verifier: AuthenticationVerifier,
        valid_kdf: KdfConfiguration,
    ) -> None:
        user = User(
            id=base_id,
            version=valid_version,
            username_index=valid_username_index,
            salt=valid_salt,
            authentication_verifier=valid_verifier,
            kdf_configuration=valid_kdf,
        )
        new_verifier = AuthenticationVerifier("B" * 42 + "A=")

        user.rotate_credentials(valid_verifier, valid_salt, new_verifier, valid_kdf)
        user.rotate_credentials(new_verifier, valid_salt, valid_verifier, valid_kdf)

        assert user.version == AggregateVersion(3)
        assert user.original_version == AggregateVersion(1)

    def test_cannot_create_user_with_invalid_id_type(
        self,
        valid_version: AggregateVersion,
        valid_username_index: UsernameIndex,
        valid_salt: MasterPasswordSalt,
        valid_verifier: AuthenticationVerifier,
        valid_kdf: KdfConfiguration,
    ) -> None:
        with pytest.raises(UserValidationError, match="id must be a UserId"):
            User(
                id="invalid_id",  # type: ignore
                version=valid_version,
                username_index=valid_username_index,
                salt=valid_salt,
                authentication_verifier=valid_verifier,
                kdf_configuration=valid_kdf,
            )

    def test_cannot_create_user_with_invalid_version_type(
        self,
        base_id: UserId,
        valid_username_index: UsernameIndex,
        valid_salt: MasterPasswordSalt,
        valid_verifier: AuthenticationVerifier,
        valid_kdf: KdfConfiguration,
    ) -> None:
        with pytest.raises(
            UserValidationError, match="version must be an AggregateVersion"
        ):
            User(
                id=base_id,
                version="invalid_version",  # type: ignore
                username_index=valid_username_index,
                salt=valid_salt,
                authentication_verifier=valid_verifier,
                kdf_configuration=valid_kdf,
            )

    def test_cannot_create_user_with_invalid_username_type(
        self,
        base_id: UserId,
        valid_version: AggregateVersion,
        valid_salt: MasterPasswordSalt,
        valid_verifier: AuthenticationVerifier,
        valid_kdf: KdfConfiguration,
    ) -> None:
        with pytest.raises(
            UserValidationError, match="username index must be a UsernameIndex"
        ):
            User(
                id=base_id,
                version=valid_version,
                username_index="invalid_username",  # type: ignore
                salt=valid_salt,
                authentication_verifier=valid_verifier,
                kdf_configuration=valid_kdf,
            )

    def test_cannot_create_user_with_the_lookup_value_instead_of_its_index(
        self,
        base_id: UserId,
        valid_version: AggregateVersion,
        valid_salt: MasterPasswordSalt,
        valid_verifier: AuthenticationVerifier,
        valid_kdf: KdfConfiguration,
    ) -> None:
        """The lookup value sent by the client must never be stored (ADR-009)."""
        lookup_value = UsernameHash("MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8=")

        with pytest.raises(
            UserValidationError, match="username index must be a UsernameIndex"
        ):
            User(
                id=base_id,
                version=valid_version,
                username_index=lookup_value,  # type: ignore[arg-type]
                salt=valid_salt,
                authentication_verifier=valid_verifier,
                kdf_configuration=valid_kdf,
            )

    def test_cannot_rotate_credentials_with_invalid_types(
        self,
        base_id: UserId,
        valid_version: AggregateVersion,
        valid_username_index: UsernameIndex,
        valid_salt: MasterPasswordSalt,
        valid_verifier: AuthenticationVerifier,
        valid_kdf: KdfConfiguration,
    ) -> None:
        user = User(
            id=base_id,
            version=valid_version,
            username_index=valid_username_index,
            salt=valid_salt,
            authentication_verifier=valid_verifier,
            kdf_configuration=valid_kdf,
        )

        new_verifier = AuthenticationVerifier("B" * 42 + "A=")
        new_kdf = KdfConfiguration("argon2id", 131072, 4, 4)

        with pytest.raises(
            UserValidationError, match="salt must be a MasterPasswordSalt"
        ):
            user.rotate_credentials(
                current_authentication_verifier=valid_verifier,
                new_salt="invalid_salt",  # type: ignore
                new_authentication_verifier=new_verifier,
                new_kdf_configuration=new_kdf,
            )

    def test_cannot_rotate_credentials_with_invalid_credentials(
        self,
        base_id: UserId,
        valid_version: AggregateVersion,
        valid_username_index: UsernameIndex,
        valid_salt: MasterPasswordSalt,
        valid_verifier: AuthenticationVerifier,
        valid_kdf: KdfConfiguration,
    ) -> None:
        user = User(
            id=base_id,
            version=valid_version,
            username_index=valid_username_index,
            salt=valid_salt,
            authentication_verifier=valid_verifier,
            kdf_configuration=valid_kdf,
        )

        wrong_verifier = AuthenticationVerifier("C" * 42 + "A=")

        new_salt = MasterPasswordSalt(base64.b64encode(b"b" * 32).decode())
        new_verifier = AuthenticationVerifier("B" * 42 + "A=")
        new_kdf = KdfConfiguration("argon2id", 131072, 4, 4)

        with pytest.raises(InvalidCredentialsError):
            user.rotate_credentials(
                current_authentication_verifier=wrong_verifier,
                new_salt=new_salt,
                new_authentication_verifier=new_verifier,
                new_kdf_configuration=new_kdf,
            )
