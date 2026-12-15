from dataclasses import FrozenInstanceError
from typing import cast

import pytest

from babylon.auth.domain.exceptions import MasterPasswordSaltValidationError
from babylon.auth.domain.value_objects import MasterPasswordSalt
from babylon.auth.domain.value_objects.master_password_salt import MAX_SALT_LENGTH


class TestMasterPasswordSalt:
    @pytest.mark.parametrize(
        "valid_salt",
        [
            "a" * 32,  # the minimum length
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
            "b" * 64,
        ],
    )
    def test_create_valid_salt(self, valid_salt: str) -> None:
        salt = MasterPasswordSalt(valid_salt)

        assert salt.value == valid_salt

    def test_accepts_a_salt_of_the_maximum_length(self) -> None:
        longest_salt = "a" * MAX_SALT_LENGTH

        assert MasterPasswordSalt(longest_salt).value == longest_salt

    @pytest.mark.parametrize(
        "oversized_length",
        [
            MAX_SALT_LENGTH + 4,  # smallest valid Base64 length above the maximum
            1_000_000,
        ],
    )
    def test_rejects_an_oversized_salt(self, oversized_length: int) -> None:
        with pytest.raises(MasterPasswordSaltValidationError):
            MasterPasswordSalt("a" * oversized_length)

    @pytest.mark.parametrize(
        "invalid_salt",
        [
            "",  # Empty
            "short",  # Too short to be cryptographically secure
            None,
            "!" * 32,
        ],
    )
    def test_cannot_create_invalid_salt(self, invalid_salt: str | None) -> None:
        with pytest.raises(MasterPasswordSaltValidationError):
            MasterPasswordSalt(cast(str, invalid_salt))

    def test_salts_must_be_immutable(self) -> None:
        # Validation only runs at construction: mutating the value would bypass it.
        salt = MasterPasswordSalt("a" * 32)

        with pytest.raises(FrozenInstanceError):
            salt.value = "!"
