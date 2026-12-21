from dataclasses import FrozenInstanceError
from typing import cast

import pytest

from babylon.auth.domain.exceptions import AggregateVersionValidationError
from babylon.auth.domain.value_objects import AggregateVersion


class TestAggregateVersion:
    def test_create_valid_version(self) -> None:
        version = AggregateVersion(1)

        assert version.value == 1

    def test_increment_version(self) -> None:
        version = AggregateVersion(1)

        assert version.next_version().value == 2

    @pytest.mark.parametrize(
        "non_integer_version",
        [
            None,
            "1",
            1.0,
            True,
            False,
        ],
    )
    def test_cannot_create_non_integer_version(
        self, non_integer_version: object
    ) -> None:
        with pytest.raises(AggregateVersionValidationError, match="must be an integer"):
            AggregateVersion(cast(int, non_integer_version))

    @pytest.mark.parametrize("non_positive_version", [0, -1])
    def test_cannot_create_non_positive_version(
        self, non_positive_version: int
    ) -> None:
        with pytest.raises(AggregateVersionValidationError, match="greater than zero"):
            AggregateVersion(non_positive_version)

    def test_versions_must_be_immutable(self) -> None:
        version = AggregateVersion(1)

        with pytest.raises(FrozenInstanceError):
            version.value = 2
