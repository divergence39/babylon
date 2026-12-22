import base64
import uuid
from typing import Any

import pytest

from babylon.auth.application.authenticate_session import AuthenticatedSessionDTO
from babylon.auth.application.exceptions import UserNotFoundError
from babylon.auth.application.rotate_credentials import (
    RotateCredentials,
    RotateCredentialsCommandDTO,
)
from babylon.auth.domain.entities import Session, User
from babylon.auth.domain.exceptions import (
    AuthenticationKeyValidationError,
    InvalidCredentialsError,
    KdfConfigurationValidationError,
    MasterPasswordSaltValidationError,
    UserConcurrencyError,
)
from babylon.auth.domain.value_objects import AuthenticationKey, UserId

from .conftest import AUTHENTICATION_KEY, OTHER_AUTHENTICATION_KEY, StoreSession
from .fakes import FakeAuthenticationVerifierDeriver, FakeUnitOfWork

NEW_AUTHENTICATION_KEY = base64.b64encode(b"N" * 32).decode()
NEW_SALT = base64.b64encode(b"T" * 32).decode()
SESSION_TOKEN_HASH = base64.b64encode(b"H" * 32).decode()


def _session_of(user_id: uuid.UUID) -> AuthenticatedSessionDTO:
    return AuthenticatedSessionDTO(
        user_id=user_id, session_token_hash=SESSION_TOKEN_HASH
    )


def _command(**overrides: Any) -> RotateCredentialsCommandDTO:
    return RotateCredentialsCommandDTO(**{
        "current_authentication_key": AUTHENTICATION_KEY,
        "new_salt": NEW_SALT,
        "new_authentication_key": NEW_AUTHENTICATION_KEY,
        "new_kdf_memory_kb": 100000,
        "new_kdf_iterations": 4,
        "new_kdf_parallelism": 2,
        **overrides,
    })


@pytest.fixture
def use_case(
    uow: FakeUnitOfWork, verifier_deriver: FakeAuthenticationVerifierDeriver
) -> RotateCredentials:
    return RotateCredentials(uow, verifier_deriver)


async def _is_stored(uow: FakeUnitOfWork, session: Session) -> bool:
    return await uow.sessions.find_by_token_hash(session.token_hash) is not None


class TestRotateCredentials:
    async def test_rotation_stores_the_new_credentials(
        self,
        use_case: RotateCredentials,
        uow: FakeUnitOfWork,
        verifier_deriver: FakeAuthenticationVerifierDeriver,
        existing_user: User,
    ) -> None:
        await use_case(_session_of(existing_user.id.value), _command())

        assert uow.committed
        user = await uow.users.find_by_id(existing_user.id)
        assert user is not None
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
        self,
        use_case: RotateCredentials,
        uow: FakeUnitOfWork,
        existing_user: User,
    ) -> None:
        # The second rotation starts from the version the first one stored, so it is
        # not a conflict, and the key of the first is now the current one.
        await use_case(_session_of(existing_user.id.value), _command())

        await use_case(
            _session_of(existing_user.id.value),
            _command(current_authentication_key=NEW_AUTHENTICATION_KEY),
        )

        user = await uow.users.find_by_id(existing_user.id)
        assert user is not None
        assert user.version.value == existing_user.version.value + 2

    async def test_an_unknown_user_is_rejected(
        self, use_case: RotateCredentials, uow: FakeUnitOfWork
    ) -> None:
        with pytest.raises(UserNotFoundError):
            await use_case(_session_of(uuid.uuid7()), _command())

        assert not uow.committed

    async def test_a_wrong_current_key_is_rejected(
        self, use_case: RotateCredentials, uow: FakeUnitOfWork, existing_user: User
    ) -> None:
        with pytest.raises(InvalidCredentialsError):
            await use_case(
                _session_of(existing_user.id.value),
                _command(current_authentication_key=OTHER_AUTHENTICATION_KEY),
            )

        assert not uow.committed

    async def test_the_stored_verifier_replayed_as_current_key_is_rejected(
        self, use_case: RotateCredentials, uow: FakeUnitOfWork, existing_user: User
    ) -> None:
        """Issue #32: a database dump must not allow taking over the account."""
        stored_verifier = existing_user.authentication_verifier.value

        with pytest.raises(InvalidCredentialsError):
            await use_case(
                _session_of(existing_user.id.value),
                _command(current_authentication_key=stored_verifier),
            )

        assert not uow.committed

    @pytest.mark.parametrize(
        ("invalid_input", "error"),
        [
            pytest.param(
                {"current_authentication_key": "a"},
                AuthenticationKeyValidationError,
                id="current-key",
            ),
            pytest.param(
                {"new_authentication_key": "a"},
                AuthenticationKeyValidationError,
                id="new-key",
            ),
            pytest.param(
                {"new_salt": "a"}, MasterPasswordSaltValidationError, id="new-salt"
            ),
            pytest.param(
                {"new_kdf_memory_kb": 1}, KdfConfigurationValidationError, id="new-kdf"
            ),
        ],
    )
    async def test_invalid_input_is_rejected_before_looking_up_the_user(
        self,
        use_case: RotateCredentials,
        uow: FakeUnitOfWork,
        existing_user: User,
        invalid_input: dict[str, Any],
        error: type[Exception],
    ) -> None:
        # The work done must not depend on what the store holds.
        with pytest.raises(error):
            await use_case(
                _session_of(existing_user.id.value), _command(**invalid_input)
            )

        assert not uow.entered


class TestSessionRevocation:
    """Specification section 7: rotating credentials revokes every session."""

    async def test_every_session_of_the_user_is_revoked(
        self,
        use_case: RotateCredentials,
        uow: FakeUnitOfWork,
        existing_user: User,
        store_session: StoreSession,
    ) -> None:
        _, first = await store_session(user_id=existing_user.id)
        _, second = await store_session(user_id=existing_user.id)

        await use_case(_session_of(existing_user.id.value), _command())

        assert not await _is_stored(uow, first)
        assert not await _is_stored(uow, second)

    async def test_the_sessions_of_other_users_are_kept(
        self,
        use_case: RotateCredentials,
        uow: FakeUnitOfWork,
        existing_user: User,
        store_session: StoreSession,
    ) -> None:
        _, other_session = await store_session(user_id=UserId(uuid.uuid7()))

        await use_case(_session_of(existing_user.id.value), _command())

        assert await _is_stored(uow, other_session)

    async def test_a_wrong_current_key_revokes_no_session(
        self,
        use_case: RotateCredentials,
        uow: FakeUnitOfWork,
        existing_user: User,
        store_session: StoreSession,
    ) -> None:
        _, session = await store_session(user_id=existing_user.id)

        with pytest.raises(InvalidCredentialsError):
            await use_case(
                _session_of(existing_user.id.value),
                _command(current_authentication_key=OTHER_AUTHENTICATION_KEY),
            )

        assert await _is_stored(uow, session)
        assert not uow.committed

    async def test_a_version_conflict_revokes_no_session(
        self,
        use_case: RotateCredentials,
        uow: FakeUnitOfWork,
        existing_user: User,
        store_session: StoreSession,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        _, session = await store_session(user_id=existing_user.id)

        async def lose_to_a_concurrent_write(user: User) -> None:
            raise UserConcurrencyError(str(user.id.value))

        monkeypatch.setattr(uow.users, "update", lose_to_a_concurrent_write)

        with pytest.raises(UserConcurrencyError):
            await use_case(_session_of(existing_user.id.value), _command())

        assert await _is_stored(uow, session)
        assert not uow.committed
