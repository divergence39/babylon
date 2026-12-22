import base64
import hashlib
import hmac
import traceback

import pytest

from babylon.auth.domain.exceptions import UsernameIndexValidationError
from babylon.auth.domain.value_objects import UsernameIndex


class TestUsernameIndex:
    def test_the_encoding_of_an_hmac_sha256_digest_is_accepted(self) -> None:
        digest = hmac.new(b"p" * 32, b"lookup value", hashlib.sha256).digest()
        encoded = base64.b64encode(digest).decode()

        assert UsernameIndex(encoded).value == encoded

    def test_a_plain_username_is_rejected(self) -> None:
        with pytest.raises(UsernameIndexValidationError):
            UsernameIndex("Spike_Spiegel")

    def test_the_error_for_a_plain_username_does_not_show_it(self) -> None:
        username = "Spike_Spiegel"

        with pytest.raises(UsernameIndexValidationError) as error_info:
            UsernameIndex(username)

        formatted = "".join(traceback.format_exception(error_info.value))
        assert username not in formatted
