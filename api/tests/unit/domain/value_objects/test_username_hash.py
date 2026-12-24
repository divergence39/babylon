import traceback

import pytest

from babylon.auth.domain.exceptions import UsernameHashValidationError
from babylon.auth.domain.value_objects import UsernameHash


class TestUsernameHash:
    def test_a_plain_username_is_rejected(self) -> None:
        with pytest.raises(UsernameHashValidationError):
            UsernameHash("Spike_Spiegel")

    def test_the_error_for_a_plain_username_does_not_show_it(self) -> None:
        username = "Spike_Spiegel"

        with pytest.raises(UsernameHashValidationError) as error_info:
            UsernameHash(username)

        formatted = "".join(traceback.format_exception(error_info.value))
        assert username[:4] not in formatted
        assert username[-4:] not in formatted
