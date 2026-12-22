"""The format shared by every 32-byte value encoded in Base64.

It is tested once, on the pattern itself. The tests of the value objects and of the
request schemas only check that each of them applies it.
"""

import base64
import string

import pytest

from babylon.auth.domain.value_objects.canonical_base64 import (
    CANONICAL_BASE64_32_BYTES_PATTERN,
)
from tests.unit.base64_cases import VALID_BASE64

_ALPHABET = string.ascii_uppercase + string.ascii_lowercase + string.digits + "+/"

# The 43rd character carries 4 bits of data and 2 unused bits, which must be zero:
# only these 16 characters of the alphabet can be there.
_LAST_CHARACTERS = "AEIMQUYcgkosw048"

CANONICAL_BASE64_CASES = [
    *[
        pytest.param(VALID_BASE64[:-2] + character + "=", id=f"last-char-{character}")
        for character in _LAST_CHARACTERS
    ],
    # The 42 characters before it can be any of the 64: it takes two values to
    # hold them all.
    pytest.param(_ALPHABET[:42] + "A=", id="start-of-the-alphabet"),
    pytest.param(_ALPHABET[-42:] + "A=", id="end-of-the-alphabet"),
    pytest.param(base64.b64encode(bytes(32)).decode(), id="all-bits-zero"),
    pytest.param(base64.b64encode(b"\xff" * 32).decode(), id="all-bits-one"),
]

# Each case breaks a single rule of the format, so it gets through as soon as a check
# loses that rule. A value that breaks several would still be refused by the others.
MALFORMED_BASE64_CASES = [
    pytest.param("", id="empty"),
    pytest.param(VALID_BASE64[1:], id="missing-character"),
    pytest.param("A" + VALID_BASE64, id="extra-character"),
    # The characters outside the alphabet are at the start, in the middle and at the
    # end of the first 42, because a check could cover only some of the positions.
    pytest.param(" " + VALID_BASE64[1:], id="space"),
    pytest.param("-" + VALID_BASE64[1:], id="url-safe-hyphen"),
    # Arabic-Indic zero: `\w` and `\d` match it, an explicit ASCII class does not.
    pytest.param(
        VALID_BASE64[:21] + chr(0x0660) + VALID_BASE64[22:], id="unicode-digit"
    ),
    pytest.param(VALID_BASE64[:21] + "=" + VALID_BASE64[22:], id="padding-inside"),
    pytest.param(VALID_BASE64[:41] + "_" + VALID_BASE64[42:], id="url-safe-underscore"),
    # Every other 43rd character. One from the alphabet sets the unused bits: the value
    # still decodes to 32 bytes, but it is not their canonical encoding.
    *[
        pytest.param(VALID_BASE64[:-2] + character + "=", id=f"last-char-{character}")
        for character in _ALPHABET + "-_"
        if character not in _LAST_CHARACTERS
    ],
    pytest.param(base64.b64encode(bytes(31)).decode(), id="31-bytes"),
    pytest.param(base64.b64encode(bytes(33)).decode(), id="33-bytes"),
    pytest.param(VALID_BASE64[:-1], id="missing-padding"),
    pytest.param(VALID_BASE64 + "=", id="extra-padding"),
    pytest.param(VALID_BASE64 + "A", id="character-after-padding"),
]


class TestCanonicalBase64Pattern:
    @pytest.mark.parametrize("canonical_value", CANONICAL_BASE64_CASES)
    def test_the_canonical_encoding_of_32_bytes_matches(
        self, canonical_value: str
    ) -> None:
        assert CANONICAL_BASE64_32_BYTES_PATTERN.fullmatch(canonical_value)

    @pytest.mark.parametrize("malformed_value", MALFORMED_BASE64_CASES)
    def test_any_other_text_does_not_match(self, malformed_value: str) -> None:
        assert not CANONICAL_BASE64_32_BYTES_PATTERN.fullmatch(malformed_value)
