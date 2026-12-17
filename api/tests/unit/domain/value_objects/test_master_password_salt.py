import base64
from dataclasses import FrozenInstanceError
from typing import cast

import pytest

from babylon.auth.domain.exceptions import MasterPasswordSaltValidationError
from babylon.auth.domain.value_objects import MasterPasswordSalt

VALID_SALT = base64.b64encode(bytes(range(32))).decode()
OTHER_VALID_SALT = base64.b64encode(b"s" * 32).decode()


class TestMasterPasswordSalt:
    @pytest.mark.parametrize(
        "valid_salt",
        [
            VALID_SALT,
            OTHER_VALID_SALT,
            base64.b64encode(bytes(32)).decode(),  # all zero bytes
            base64.b64encode(b"\xff" * 32).decode(),  # all one bits
        ],
    )
    def test_accepts_the_canonical_base64_encoding_of_32_bytes(
        self, valid_salt: str
    ) -> None:
        assert MasterPasswordSalt(valid_salt).value == valid_salt

    @pytest.mark.parametrize(
        "invalid_salt",
        [
            "",  # empty
            None,  # not a string
            "short",
            VALID_SALT[:-1],  # 43 characters
            VALID_SALT + "A",  # 45 characters
            "a" * 10_000,  # oversized
            base64.b64encode(bytes(31)).decode(),  # valid Base64 of 31 bytes
            base64.b64encode(bytes(33)).decode(),  # valid Base64 of 33 bytes
            "!" * 44,  # right length, not Base64
            chr(0x0660) * 42 + "A=",  # Unicode digits: only ASCII classes match
            "a" * 44,  # Base64 alphabet but no padding: decodes to 33 bytes
            VALID_SALT + "\n",  # trailing newline
            # Decodes to the same 32 bytes as VALID_SALT but sets the two unused
            # bits of the last character, so it is not the canonical encoding.
            VALID_SALT[:-2] + "9=",
        ],
    )
    def test_rejects_values_that_are_not_a_canonical_base64_32_byte_salt(
        self, invalid_salt: str | None
    ) -> None:
        with pytest.raises(MasterPasswordSaltValidationError):
            MasterPasswordSalt(cast(str, invalid_salt))

    def test_salts_must_be_immutable(self) -> None:
        # Validation only runs at construction: mutating the value would bypass it.
        salt = MasterPasswordSalt(VALID_SALT)

        with pytest.raises(FrozenInstanceError):
            salt.value = "!"
