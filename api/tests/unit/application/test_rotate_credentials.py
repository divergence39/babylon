import base64
import uuid
from typing import Any

import pytest

from babylon.auth.application.exceptions import UserNotFoundError
from babylon.auth.application.rotate_credentials import (
    RotateCredentials,
    RotateCredentialsCommandDTO,
)
from babylon.auth.domain.entities import Session, User
from babylon.auth.domain.exceptions import (
    AuthenticationKeyValidationError,
    InvalidCredentialsError,
    UserConcurrencyError,
)
from babylon.auth.domain.value_objects import AuthenticationKey, UserId

from .fakes import FakeUnitOfWork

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


@pytest.fixture
def open_session(uow, clock, session_token_service):
    """Store a session of the given user and return it."""

    async def _open(user_id: UserId) -> Session:
        session = Session(
            token_hash=session_token_service.hash_token(
                session_token_service.generate_token()
            ),
            user_id=user_id,
            issued_at=clock.now(),
            last_used_at=clock.now(),
        )
        await uow.sessions.add(session)
        return session

    return _open


async def _is_stored(uow: FakeUnitOfWork, session: Session) -> bool:
    return await uow.sessions.find_by_token_hash(session.token_hash) is not None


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


class TestSessionRevocation:
    """Specification section 7: rotating credentials revokes every session."""

    async def test_every_session_of_the_user_is_revoked(
        self, uow, verifier_deriver, existing_user, authentication_key, open_session
    ):
        sessions = [
            await open_session(existing_user.id),
            await open_session(existing_user.id),
        ]
        use_case = RotateCredentials(uow, verifier_deriver)

        await use_case(_command(existing_user.id.value, authentication_key))

        for session in sessions:
            assert not await _is_stored(uow, session)

    async def test_the_sessions_of_other_users_are_kept(
        self, uow, verifier_deriver, existing_user, authentication_key, open_session
    ):
        other_session = await open_session(UserId(uuid.uuid7()))
        use_case = RotateCredentials(uow, verifier_deriver)

        await use_case(_command(existing_user.id.value, authentication_key))

        assert await _is_stored(uow, other_session)

    async def test_the_revocation_is_committed_with_the_new_credentials(
        self, uow, verifier_deriver, existing_user, authentication_key, open_session
    ):
        await open_session(existing_user.id)
        committed_states: list[bool] = []
        original_delete = uow.sessions.delete_all_of_user

        async def delete_and_record(user_id: UserId) -> None:
            await original_delete(user_id)
            committed_states.append(uow.committed)

        uow.sessions.delete_all_of_user = delete_and_record
        use_case = RotateCredentials(uow, verifier_deriver)

        await use_case(_command(existing_user.id.value, authentication_key))

        # Deleted before the commit, so both changes share one transaction.
        assert committed_states == [False]
        assert uow.committed

    async def test_a_wrong_current_key_revokes_no_session(
        self,
        uow,
        verifier_deriver,
        existing_user,
        other_authentication_key,
        open_session,
    ):
        session = await open_session(existing_user.id)
        use_case = RotateCredentials(uow, verifier_deriver)

        with pytest.raises(InvalidCredentialsError):
            await use_case(_command(existing_user.id.value, other_authentication_key))

        assert await _is_stored(uow, session)
        assert not uow.committed

    async def test_a_version_conflict_revokes_no_session(
        self, uow, verifier_deriver, existing_user, authentication_key, open_session
    ):
        session = await open_session(existing_user.id)
        original_find_by_id = uow.users.find_by_id

        async def find_then_lose_the_race(user_id: UserId) -> User | None:
            user: User | None = await original_find_by_id(user_id)
            # Another request rotates the same user between the read and the update.
            competing = await original_find_by_id(user_id)
            competing.rotate_credentials(
                existing_user.authentication_verifier,
                existing_user.salt,
                existing_user.authentication_verifier,
                existing_user.kdf_configuration,
            )
            await uow.users.update(competing)
            return user

        uow.users.find_by_id = find_then_lose_the_race
        use_case = RotateCredentials(uow, verifier_deriver)

        with pytest.raises(UserConcurrencyError):
            await use_case(_command(existing_user.id.value, authentication_key))

        assert await _is_stored(uow, session)
        assert not uow.committed
