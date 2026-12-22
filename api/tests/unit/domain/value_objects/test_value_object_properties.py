"""Properties shared by the value objects.

What is specific to one of them is tested in its own file.
"""

import base64
from dataclasses import FrozenInstanceError
from uuid import UUID

import pytest

from babylon.auth.domain.value_objects import (
    AggregateVersion,
    AuthenticationKey,
    AuthenticationVerifier,
    KdfConfiguration,
    MasterPasswordSalt,
    SessionToken,
    SessionTokenHash,
    UserId,
    UsernameHash,
    UsernameIndex,
)

VALUE = base64.b64encode(bytes(range(32))).decode()
# Equal text in another string object: a comparison by identity instead of by value
# would pass if both sides held the same one.
VALUE_COPY = VALUE.encode().decode()
OTHER_VALUE = base64.b64encode(b"o" * 32).decode()
UUID_V7 = UUID("017f22e2-79b0-7cc3-98c4-dc0c0c07398f")
OTHER_UUID_V7 = UUID("017f22e2-79b0-7cc3-98c4-dc0c0c073990")


class TestEquality:
    @pytest.mark.parametrize(
        ("first", "second"),
        [
            pytest.param(
                AuthenticationKey(VALUE),
                AuthenticationKey(VALUE_COPY),
                id="authentication-key",
            ),
            pytest.param(
                AuthenticationVerifier(VALUE),
                AuthenticationVerifier(VALUE_COPY),
                id="authentication-verifier",
            ),
            pytest.param(
                SessionToken(VALUE), SessionToken(VALUE_COPY), id="session-token"
            ),
            pytest.param(
                SessionTokenHash(VALUE),
                SessionTokenHash(VALUE_COPY),
                id="session-token-hash",
            ),
            pytest.param(
                UsernameHash(VALUE), UsernameHash(VALUE_COPY), id="username-hash"
            ),
            pytest.param(
                UsernameIndex(VALUE), UsernameIndex(VALUE_COPY), id="username-index"
            ),
            pytest.param(
                MasterPasswordSalt(VALUE),
                MasterPasswordSalt(VALUE_COPY),
                id="master-password-salt",
            ),
            pytest.param(
                KdfConfiguration("argon2id", 65_536, 3, 4),
                KdfConfiguration("argon2id", 65_536, 3, 4),
                id="kdf-configuration",
            ),
            pytest.param(AggregateVersion(1), AggregateVersion(1), id="version"),
            pytest.param(UserId(UUID_V7), UserId(UUID_V7), id="user-id"),
        ],
    )
    def test_two_value_objects_with_the_same_value_are_equal(
        self, first: object, second: object
    ) -> None:
        assert first == second

    @pytest.mark.parametrize(
        ("first", "second"),
        [
            pytest.param(
                AuthenticationKey(VALUE),
                AuthenticationKey(OTHER_VALUE),
                id="authentication-key",
            ),
            pytest.param(
                AuthenticationVerifier(VALUE),
                AuthenticationVerifier(OTHER_VALUE),
                id="authentication-verifier",
            ),
            pytest.param(
                SessionToken(VALUE), SessionToken(OTHER_VALUE), id="session-token"
            ),
            pytest.param(
                SessionTokenHash(VALUE),
                SessionTokenHash(OTHER_VALUE),
                id="session-token-hash",
            ),
            pytest.param(
                UsernameHash(VALUE), UsernameHash(OTHER_VALUE), id="username-hash"
            ),
            pytest.param(
                UsernameIndex(VALUE), UsernameIndex(OTHER_VALUE), id="username-index"
            ),
            pytest.param(
                MasterPasswordSalt(VALUE),
                MasterPasswordSalt(OTHER_VALUE),
                id="master-password-salt",
            ),
            pytest.param(
                KdfConfiguration("argon2id", 65_536, 3, 4),
                KdfConfiguration("argon2id", 131_072, 3, 4),
                id="kdf-memory",
            ),
            pytest.param(
                KdfConfiguration("argon2id", 65_536, 3, 4),
                KdfConfiguration("argon2id", 65_536, 5, 4),
                id="kdf-iterations",
            ),
            pytest.param(
                KdfConfiguration("argon2id", 65_536, 3, 4),
                KdfConfiguration("argon2id", 65_536, 3, 8),
                id="kdf-parallelism",
            ),
            pytest.param(AggregateVersion(1), AggregateVersion(2), id="version"),
            pytest.param(UserId(UUID_V7), UserId(OTHER_UUID_V7), id="user-id"),
        ],
    )
    def test_two_value_objects_with_different_values_are_not_equal(
        self, first: object, second: object
    ) -> None:
        assert first != second

    @pytest.mark.parametrize(
        "value_object",
        [
            pytest.param(AuthenticationKey(VALUE), id="authentication-key"),
            pytest.param(AuthenticationVerifier(VALUE), id="authentication-verifier"),
            pytest.param(SessionToken(VALUE), id="session-token"),
            pytest.param(SessionTokenHash(VALUE), id="session-token-hash"),
        ],
    )
    def test_a_value_object_does_not_equal_another_type_with_the_same_value(
        self, value_object: object
    ) -> None:
        """These four write their own comparison instead of the generated one."""
        assert value_object != MasterPasswordSalt(VALUE)


class TestImmutability:
    @pytest.mark.parametrize(
        ("value_object", "field", "new_value"),
        [
            pytest.param(
                AuthenticationKey(VALUE), "value", OTHER_VALUE, id="authentication-key"
            ),
            pytest.param(
                AuthenticationVerifier(VALUE),
                "value",
                OTHER_VALUE,
                id="authentication-verifier",
            ),
            pytest.param(SessionToken(VALUE), "value", OTHER_VALUE, id="session-token"),
            pytest.param(
                SessionTokenHash(VALUE), "value", OTHER_VALUE, id="session-token-hash"
            ),
            pytest.param(UsernameHash(VALUE), "value", OTHER_VALUE, id="username-hash"),
            pytest.param(
                UsernameIndex(VALUE), "value", OTHER_VALUE, id="username-index"
            ),
            pytest.param(
                MasterPasswordSalt(VALUE),
                "value",
                OTHER_VALUE,
                id="master-password-salt",
            ),
            pytest.param(
                KdfConfiguration("argon2id", 65_536, 3, 4),
                "memory_kb",
                131_072,
                id="kdf-configuration",
            ),
            pytest.param(AggregateVersion(1), "value", 2, id="version"),
            pytest.param(UserId(UUID_V7), "value", OTHER_UUID_V7, id="user-id"),
        ],
    )
    def test_a_field_cannot_be_reassigned(
        self, value_object: object, field: str, new_value: object
    ) -> None:
        """Validation runs only at construction: a new value would bypass it."""
        with pytest.raises(FrozenInstanceError):
            setattr(value_object, field, new_value)
