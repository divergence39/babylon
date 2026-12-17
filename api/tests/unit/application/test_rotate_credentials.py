import base64
import uuid
from typing import Any

import pytest

from babylon.auth.application.exceptions import UserNotFoundError
from babylon.auth.application.rotate_credentials import (
    RotateCredentials,
    RotateCredentialsCommandDTO,
)
from babylon.auth.domain.exceptions import (
    AuthenticationKeyValidationError,
    InvalidCredentialsError,
)
from babylon.auth.domain.value_objects import AuthenticationKey

USERNAME_HASH = "MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8="
NEW_AUTHENTICATION_KEY = base64.b64encode(b"N" * 32).decode()
NEW_SALT = base64.b64encode(b"T" * 32).decode()


def _command(
    user_id: uuid.UUID, current_authentication_key: str, **overrides: Any
) -> RotateCredentialsCommandDTO:
    return RotateCredentialsCommandDTO(**{
        "user_id": user_id,
        "current_authentication_key": current_authentication_key,
        "new_salt": NEW_SALT,
        "new_authentication_key": NEW_AUTHENTICATION_KEY,
        "new_kdf_memory_kb": 100000,
        "new_kdf_iterations": 4,
        "new_kdf_parallelism": 2,
        **overrides,
    })


@pytest.fixture
async def existing_user(uow, user_factory):
    user = user_factory(USERNAME_HASH)
    await uow.users.add(user)
    return user


class TestRotateCredentials:
    async def test_rotation_stores_the_new_credentials(
        self, uow, verifier_deriver, existing_user, authentication_key
    ):
        use_case = RotateCredentials(uow, verifier_deriver)

        await use_case(_command(existing_user.id.value, authentication_key))

        assert uow.committed
        user = await uow.users.find_by_id(existing_user.id)
        assert user.salt.value == NEW_SALT
        assert user.authentication_verifier == verifier_deriver.derive_verifier(
            AuthenticationKey(NEW_AUTHENTICATION_KEY)
        )
        assert user.authentication_verifier.value != NEW_AUTHENTICATION_KEY
        assert user.kdf_configuration.memory_kb == 100000
        assert user.kdf_configuration.iterations == 4
        assert user.kdf_configuration.parallelism == 2
        assert user.version.value == existing_user.version.value + 1
        assert user.username_index == existing_user.username_index

    async def test_a_rotated_user_can_rotate_again(
        self, uow, verifier_deriver, existing_user, authentication_key
    ):
        # Reloading a saved user is not a conflict: the stored version is the
        # one the reloaded user was built with.
        use_case = RotateCredentials(uow, verifier_deriver)
        await use_case(_command(existing_user.id.value, authentication_key))

        await use_case(_command(existing_user.id.value, NEW_AUTHENTICATION_KEY))

        user = await uow.users.find_by_id(existing_user.id)
        assert user.version.value == existing_user.version.value + 2

    async def test_an_unknown_user_is_rejected_after_deriving_both_verifiers(
        self, uow, verifier_deriver, authentication_key
    ):
        # Specification §7: both verifiers are computed before the lookup, so
        # an unknown user id does not skip that work.
        use_case = RotateCredentials(uow, verifier_deriver)

        with pytest.raises(UserNotFoundError):
            await use_case(_command(uuid.uuid7(), authentication_key))

        assert verifier_deriver.calls == [
            AuthenticationKey(authentication_key),
            AuthenticationKey(NEW_AUTHENTICATION_KEY),
        ]
        assert not uow.committed
        assert uow.rolled_back

    async def test_a_wrong_current_key_is_rejected(
        self, uow, verifier_deriver, existing_user, other_authentication_key
    ):
        use_case = RotateCredentials(uow, verifier_deriver)

        with pytest.raises(InvalidCredentialsError):
            await use_case(_command(existing_user.id.value, other_authentication_key))

        assert not uow.committed
        assert uow.rolled_back

    async def test_the_stored_verifier_replayed_as_current_key_is_rejected(
        self, uow, verifier_deriver, existing_user
    ):
        """Issue #32: a database dump must not allow taking over the account."""
        use_case = RotateCredentials(uow, verifier_deriver)
        stored_verifier = existing_user.authentication_verifier.value

        with pytest.raises(InvalidCredentialsError):
            await use_case(_command(existing_user.id.value, stored_verifier))

        assert not uow.committed

    @pytest.mark.parametrize(
        "key_field", ["current_authentication_key", "new_authentication_key"]
    )
    async def test_a_malformed_key_is_rejected_before_looking_up_the_user(
        self, uow, verifier_deriver, existing_user, authentication_key, key_field
    ):
        # A validation error raised after the lookup would reveal who exists.
        use_case = RotateCredentials(uow, verifier_deriver)
        keys = {
            "current_authentication_key": authentication_key,
            key_field: "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$YQ",
        }
        command = _command(existing_user.id.value, **keys)

        with pytest.raises(AuthenticationKeyValidationError):
            await use_case(command)

        assert not uow.rolled_back
