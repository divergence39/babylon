"""Properties shared by the value objects.

What is specific to one of them is tested in its own file.
"""

import base64
import traceback
from dataclasses import FrozenInstanceError
from typing import cast
from uuid import UUID

import pytest

from babylon.auth.domain.exceptions import (
    AuthenticationKeyValidationError,
    AuthenticationVerifierValidationError,
    MasterPasswordSaltValidationError,
    SessionTokenHashValidationError,
    SessionTokenValidationError,
    UsernameHashValidationError,
    UsernameIndexValidationError,
)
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
from babylon.shared.domain.exceptions import DomainValidationError
from tests.unit.base64_cases import (
    CANONICAL_BASE64_CASES,
    MALFORMED_BASE64_CASES,
    VALID_BASE64,
)

# Equal text in another string object: a comparison by identity instead of by value
# would pass if both sides held the same one.
VALID_BASE64_COPY = VALID_BASE64.encode().decode()
OTHER_VALID_BASE64 = base64.b64encode(b"o" * 32).decode()
UUID_V7 = UUID("017f22e2-79b0-7cc3-98c4-dc0c0c07398f")
OTHER_UUID_V7 = UUID("017f22e2-79b0-7cc3-98c4-dc0c0c073990")

type Base64ValueObject = (
    AuthenticationKey
    | AuthenticationVerifier
    | SessionToken
    | SessionTokenHash
    | UsernameHash
    | UsernameIndex
    | MasterPasswordSalt
)

EACH_BASE64_VALUE_OBJECT_AND_ITS_ERROR = pytest.mark.parametrize(
    ("value_object_class", "error_class"),
    [
        pytest.param(
            AuthenticationKey,
            AuthenticationKeyValidationError,
            id="authentication-key",
        ),
        pytest.param(
            AuthenticationVerifier,
            AuthenticationVerifierValidationError,
            id="authentication-verifier",
        ),
        pytest.param(SessionToken, SessionTokenValidationError, id="session-token"),
        pytest.param(
            SessionTokenHash, SessionTokenHashValidationError, id="session-token-hash"
        ),
        pytest.param(UsernameHash, UsernameHashValidationError, id="username-hash"),
        pytest.param(UsernameIndex, UsernameIndexValidationError, id="username-index"),
        pytest.param(
            MasterPasswordSalt,
            MasterPasswordSaltValidationError,
            id="master-password-salt",
        ),
    ],
)

EACH_CONFIDENTIAL_VALUE_OBJECT = pytest.mark.parametrize(
    "value_object",
    [
        # Whoever holds the key or the token can act as the user.
        pytest.param(AuthenticationKey(VALID_BASE64), id="authentication-key"),
        pytest.param(SessionToken(VALID_BASE64), id="session-token"),
        # With the pepper, it lets an attacker test master passwords offline.
        pytest.param(
            AuthenticationVerifier(VALID_BASE64), id="authentication-verifier"
        ),
        # It can be checked against a dictionary of usernames.
        pytest.param(UsernameHash(VALID_BASE64), id="username-hash"),
        # It identifies a user in storage.
        pytest.param(UsernameIndex(VALID_BASE64), id="username-index"),
        # ADR-011 does not require it to stay secret: hiding it is a precaution.
        pytest.param(SessionTokenHash(VALID_BASE64), id="session-token-hash"),
    ],
)


class TestCanonicalBase64:
    @pytest.mark.parametrize("canonical_value", CANONICAL_BASE64_CASES)
    @pytest.mark.parametrize(
        "value_object_class",
        [
            pytest.param(AuthenticationKey, id="authentication-key"),
            pytest.param(AuthenticationVerifier, id="authentication-verifier"),
            pytest.param(SessionToken, id="session-token"),
            pytest.param(SessionTokenHash, id="session-token-hash"),
            pytest.param(UsernameHash, id="username-hash"),
            pytest.param(UsernameIndex, id="username-index"),
            pytest.param(MasterPasswordSalt, id="master-password-salt"),
        ],
    )
    def test_the_canonical_encoding_of_32_bytes_is_accepted(
        self, value_object_class: type[Base64ValueObject], canonical_value: str
    ) -> None:
        assert value_object_class(canonical_value).value == canonical_value

    @pytest.mark.parametrize("malformed_value", MALFORMED_BASE64_CASES)
    @EACH_BASE64_VALUE_OBJECT_AND_ITS_ERROR
    def test_any_other_text_is_rejected(
        self,
        value_object_class: type[Base64ValueObject],
        error_class: type[DomainValidationError],
        malformed_value: str,
    ) -> None:
        with pytest.raises(error_class, match="canonical Base64"):
            value_object_class(malformed_value)

    @pytest.mark.parametrize(
        "not_a_string",
        [
            pytest.param(VALID_BASE64.encode(), id="bytes"),
            pytest.param(None, id="none"),
        ],
    )
    @EACH_BASE64_VALUE_OBJECT_AND_ITS_ERROR
    def test_a_value_that_is_not_a_string_is_rejected(
        self,
        value_object_class: type[Base64ValueObject],
        error_class: type[DomainValidationError],
        not_a_string: object,
    ) -> None:
        with pytest.raises(error_class, match="must be a string"):
            value_object_class(cast(str, not_a_string))


class TestConfidentiality:
    """Representations and errors may end up in logs.

    The salt is not confidential, since the server sends it to anyone who asks for
    the login options, but a rejected value may be anything, so its error is
    checked as well.
    """

    # Part of a value is a leak too, such as its first characters or the last ones
    # after a mask: each test looks for both ends, not for the whole value.

    @EACH_CONFIDENTIAL_VALUE_OBJECT
    def test_the_repr_does_not_show_the_value(self, value_object: object) -> None:
        shown = repr(value_object)

        assert VALID_BASE64[:4] not in shown
        assert VALID_BASE64[-4:] not in shown

    @EACH_CONFIDENTIAL_VALUE_OBJECT
    def test_the_text_form_does_not_show_the_value(self, value_object: object) -> None:
        shown = str(value_object)

        assert VALID_BASE64[:4] not in shown
        assert VALID_BASE64[-4:] not in shown

    @EACH_CONFIDENTIAL_VALUE_OBJECT
    def test_the_repr_of_a_container_does_not_show_the_value(
        self, value_object: object
    ) -> None:
        shown = repr([value_object])

        assert VALID_BASE64[:4] not in shown
        assert VALID_BASE64[-4:] not in shown

    @EACH_BASE64_VALUE_OBJECT_AND_ITS_ERROR
    def test_the_error_for_a_malformed_value_does_not_show_it(
        self,
        value_object_class: type[Base64ValueObject],
        error_class: type[DomainValidationError],
    ) -> None:
        # Almost a valid value: a client bug would send something this close to a
        # real credential.
        malformed_value = VALID_BASE64[:-2] + "9="

        with pytest.raises(error_class, match="canonical Base64") as error_info:
            value_object_class(malformed_value)

        formatted = "".join(traceback.format_exception(error_info.value))
        assert malformed_value[:4] not in formatted
        assert malformed_value[-4:] not in formatted

    @EACH_BASE64_VALUE_OBJECT_AND_ITS_ERROR
    def test_the_error_for_a_value_of_the_wrong_type_does_not_show_it(
        self,
        value_object_class: type[Base64ValueObject],
        error_class: type[DomainValidationError],
    ) -> None:
        with pytest.raises(error_class) as error_info:
            value_object_class(cast(str, VALID_BASE64.encode()))

        # The bytes form, b'...', contains the text, so this finds both.
        formatted = "".join(traceback.format_exception(error_info.value))
        assert VALID_BASE64[:4] not in formatted
        assert VALID_BASE64[-4:] not in formatted


class TestEquality:
    @pytest.mark.parametrize(
        ("first", "second"),
        [
            pytest.param(
                AuthenticationKey(VALID_BASE64),
                AuthenticationKey(VALID_BASE64_COPY),
                id="authentication-key",
            ),
            pytest.param(
                AuthenticationVerifier(VALID_BASE64),
                AuthenticationVerifier(VALID_BASE64_COPY),
                id="authentication-verifier",
            ),
            pytest.param(
                SessionToken(VALID_BASE64),
                SessionToken(VALID_BASE64_COPY),
                id="session-token",
            ),
            pytest.param(
                SessionTokenHash(VALID_BASE64),
                SessionTokenHash(VALID_BASE64_COPY),
                id="session-token-hash",
            ),
            pytest.param(
                UsernameHash(VALID_BASE64),
                UsernameHash(VALID_BASE64_COPY),
                id="username-hash",
            ),
            pytest.param(
                UsernameIndex(VALID_BASE64),
                UsernameIndex(VALID_BASE64_COPY),
                id="username-index",
            ),
            pytest.param(
                MasterPasswordSalt(VALID_BASE64),
                MasterPasswordSalt(VALID_BASE64_COPY),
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
                AuthenticationKey(VALID_BASE64),
                AuthenticationKey(OTHER_VALID_BASE64),
                id="authentication-key",
            ),
            pytest.param(
                AuthenticationVerifier(VALID_BASE64),
                AuthenticationVerifier(OTHER_VALID_BASE64),
                id="authentication-verifier",
            ),
            pytest.param(
                SessionToken(VALID_BASE64),
                SessionToken(OTHER_VALID_BASE64),
                id="session-token",
            ),
            pytest.param(
                SessionTokenHash(VALID_BASE64),
                SessionTokenHash(OTHER_VALID_BASE64),
                id="session-token-hash",
            ),
            pytest.param(
                UsernameHash(VALID_BASE64),
                UsernameHash(OTHER_VALID_BASE64),
                id="username-hash",
            ),
            pytest.param(
                UsernameIndex(VALID_BASE64),
                UsernameIndex(OTHER_VALID_BASE64),
                id="username-index",
            ),
            pytest.param(
                MasterPasswordSalt(VALID_BASE64),
                MasterPasswordSalt(OTHER_VALID_BASE64),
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
            pytest.param(AuthenticationKey(VALID_BASE64), id="authentication-key"),
            pytest.param(
                AuthenticationVerifier(VALID_BASE64), id="authentication-verifier"
            ),
            pytest.param(SessionToken(VALID_BASE64), id="session-token"),
            pytest.param(SessionTokenHash(VALID_BASE64), id="session-token-hash"),
        ],
    )
    def test_a_value_object_does_not_equal_another_type_with_the_same_value(
        self, value_object: object
    ) -> None:
        """These four write their own comparison instead of the generated one."""
        assert value_object != MasterPasswordSalt(VALID_BASE64)


class TestImmutability:
    @pytest.mark.parametrize(
        ("value_object", "field", "new_value"),
        [
            pytest.param(
                AuthenticationKey(VALID_BASE64),
                "value",
                OTHER_VALID_BASE64,
                id="authentication-key",
            ),
            pytest.param(
                AuthenticationVerifier(VALID_BASE64),
                "value",
                OTHER_VALID_BASE64,
                id="authentication-verifier",
            ),
            pytest.param(
                SessionToken(VALID_BASE64),
                "value",
                OTHER_VALID_BASE64,
                id="session-token",
            ),
            pytest.param(
                SessionTokenHash(VALID_BASE64),
                "value",
                OTHER_VALID_BASE64,
                id="session-token-hash",
            ),
            pytest.param(
                UsernameHash(VALID_BASE64),
                "value",
                OTHER_VALID_BASE64,
                id="username-hash",
            ),
            pytest.param(
                UsernameIndex(VALID_BASE64),
                "value",
                OTHER_VALID_BASE64,
                id="username-index",
            ),
            pytest.param(
                MasterPasswordSalt(VALID_BASE64),
                "value",
                OTHER_VALID_BASE64,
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
