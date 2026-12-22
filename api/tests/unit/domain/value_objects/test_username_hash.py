import base64
import hashlib
import traceback

import pytest

from babylon.auth.domain.exceptions import UsernameHashValidationError
from babylon.auth.domain.value_objects import UsernameHash


class TestUsernameHash:
    def test_the_encoding_of_a_sha256_digest_is_accepted(self) -> None:
        encoded = base64.b64encode(hashlib.sha256(b"spike.spiegel").digest()).decode()

        assert UsernameHash(encoded).value == encoded

    def test_a_plain_username_is_rejected(self) -> None:
        with pytest.raises(UsernameHashValidationError):
            UsernameHash("Spike_Spiegel")

    def test_the_error_for_a_plain_username_does_not_show_it(self) -> None:
        username = "Spike_Spiegel"

        with pytest.raises(UsernameHashValidationError) as error_info:
            UsernameHash(username)

        formatted = "".join(traceback.format_exception(error_info.value))
        assert username not in formatted
