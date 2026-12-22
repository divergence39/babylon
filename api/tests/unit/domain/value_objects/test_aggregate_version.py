from typing import cast

import pytest

from babylon.auth.domain.exceptions import AggregateVersionValidationError
from babylon.auth.domain.value_objects import AggregateVersion


class TestAggregateVersion:
    def test_a_positive_integer_is_accepted(self) -> None:
        version = AggregateVersion(1)

        assert version.value == 1

    def test_the_next_version_is_one_higher(self) -> None:
        version = AggregateVersion(1)

        assert version.next_version().value == 2

    @pytest.mark.parametrize(
        "not_an_integer",
        [
            pytest.param(None, id="none"),
            pytest.param("1", id="str"),
            pytest.param(1.0, id="whole-float"),
            pytest.param(True, id="true"),
            pytest.param(False, id="false"),
        ],
    )
    def test_a_value_that_is_not_an_integer_is_rejected(
        self, not_an_integer: object
    ) -> None:
        with pytest.raises(AggregateVersionValidationError, match="must be an integer"):
            AggregateVersion(cast(int, not_an_integer))

    @pytest.mark.parametrize(
        "non_positive_version",
        [pytest.param(0, id="zero"), pytest.param(-1, id="negative")],
    )
    def test_a_version_that_is_not_positive_is_rejected(
        self, non_positive_version: int
    ) -> None:
        with pytest.raises(AggregateVersionValidationError, match="greater than zero"):
            AggregateVersion(non_positive_version)
