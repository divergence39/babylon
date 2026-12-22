import uuid
from typing import cast

import pytest

from babylon.auth.domain.exceptions import UserIdValidationError
from babylon.auth.domain.value_objects import UserId


class TestUserId:
    def test_a_uuid_of_version_7_is_accepted(self) -> None:
        raw_uuid = uuid.uuid7()
        user_id = UserId(raw_uuid)

        assert user_id.value == raw_uuid

    @pytest.mark.parametrize(
        "invalid_id",
        [
            "12345",
            "not-a-uuid",
            uuid.uuid1(),
            uuid.uuid3(uuid.NAMESPACE_DNS, "babylon.invalid"),
            uuid.uuid4(),
            uuid.uuid5(uuid.NAMESPACE_DNS, "babylon.invalid"),
            uuid.uuid6(),
            uuid.uuid8(),
        ],
    )
    def test_a_value_that_is_not_a_version_7_uuid_is_rejected(
        self, invalid_id: object
    ) -> None:
        with pytest.raises(UserIdValidationError):
            UserId(cast(uuid.UUID, invalid_id))

    def test_equal_user_ids_can_key_the_same_dictionary_entry(self) -> None:
        raw_uuid = uuid.uuid7()
        users = {UserId(raw_uuid): "user"}

        assert users[UserId(raw_uuid)] == "user"
