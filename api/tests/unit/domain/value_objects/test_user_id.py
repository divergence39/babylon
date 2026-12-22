from typing import cast
from uuid import UUID

import pytest

from babylon.auth.domain.exceptions import UserIdValidationError
from babylon.auth.domain.value_objects import UserId

UUID_V7 = UUID("017f22e2-79b0-7cc3-98c4-dc0c0c07398f")


class TestUserId:
    def test_a_uuid_of_version_7_is_accepted(self) -> None:
        assert UserId(UUID_V7).value == UUID_V7

    # Each value differs from UUID_V7 only in the digit that sets the version
    # (the 13th) or the variant (the 17th).
    @pytest.mark.parametrize(
        "other_uuid",
        [
            pytest.param(UUID("017f22e2-79b0-1cc3-98c4-dc0c0c07398f"), id="version-1"),
            pytest.param(UUID("017f22e2-79b0-3cc3-98c4-dc0c0c07398f"), id="version-3"),
            pytest.param(UUID("017f22e2-79b0-4cc3-98c4-dc0c0c07398f"), id="version-4"),
            pytest.param(UUID("017f22e2-79b0-5cc3-98c4-dc0c0c07398f"), id="version-5"),
            pytest.param(UUID("017f22e2-79b0-6cc3-98c4-dc0c0c07398f"), id="version-6"),
            pytest.param(UUID("017f22e2-79b0-8cc3-98c4-dc0c0c07398f"), id="version-8"),
            # The version digit has a meaning only in the RFC 9562 variant.
            pytest.param(
                UUID("017f22e2-79b0-7cc3-18c4-dc0c0c07398f"), id="non-rfc-variant"
            ),
        ],
    )
    def test_a_uuid_that_is_not_of_version_7_is_rejected(
        self, other_uuid: UUID
    ) -> None:
        with pytest.raises(UserIdValidationError, match="must be a UUIDv7 value"):
            UserId(other_uuid)

    @pytest.mark.parametrize(
        "text",
        [
            pytest.param(str(UUID_V7), id="valid-uuid-as-text"),
            pytest.param("not-a-uuid", id="not-a-uuid"),
        ],
    )
    def test_a_text_is_rejected_whether_or_not_it_spells_a_uuid(
        self, text: str
    ) -> None:
        with pytest.raises(UserIdValidationError, match="must be a UUID instance"):
            UserId(cast(UUID, text))

    def test_equal_user_ids_can_key_the_same_dictionary_entry(self) -> None:
        users = {UserId(UUID_V7): "user"}

        assert users[UserId(UUID_V7)] == "user"
