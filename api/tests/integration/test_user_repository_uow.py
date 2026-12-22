import asyncio
import base64
import json
import traceback
from collections.abc import Awaitable, Callable

import pytest
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
)

from babylon.auth.domain.entities import User
from babylon.auth.domain.exceptions import (
    KdfConfigurationValidationError,
    UserAlreadyExistsError,
    UserConcurrencyError,
)
from babylon.auth.domain.value_objects import (
    AggregateVersion,
    AuthenticationVerifier,
    KdfConfiguration,
    MasterPasswordSalt,
    UserId,
)
from babylon.auth.infrastructure.database.models import UserModel
from babylon.auth.infrastructure.database.uow import SqlAlchemyUnitOfWork
from babylon.shared.domain.exceptions import DomainValidationError
from babylon.shared.infrastructure.database.exceptions import CorruptedRecordError

from .factories import UserFactory, sensitive_values


@pytest.mark.asyncio
async def test_save_and_find_user_returns_pure_domain_entity(
    uow: SqlAlchemyUnitOfWork,
    user_factory: type[UserFactory],
) -> None:
    """Asserts that a user can be saved and retrieved by ID as a pure Domain Entity."""
    user = user_factory.build()

    async with uow:
        await uow.users.add(user)
        await uow.commit()

    async with uow:
        retrieved_user = await uow.users.find_by_id(user.id)

    assert retrieved_user is not None
    assert retrieved_user.id == user.id
    assert retrieved_user.username_index == user.username_index
    assert retrieved_user.salt == user.salt
    assert retrieved_user.authentication_verifier == user.authentication_verifier
    assert retrieved_user.kdf_configuration == user.kdf_configuration
    assert retrieved_user.version == user.version


@pytest.mark.asyncio
async def test_last_modification_time_set_on_insert(
    uow: SqlAlchemyUnitOfWork,
    user_factory: type[UserFactory],
    db_session: AsyncSession,
) -> None:
    """Asserts inserts record a timezone-aware last modification timestamp."""
    user = user_factory.build()

    async with uow:
        await uow.users.add(user)
        await uow.commit()

    result = await db_session.execute(
        select(UserModel)
        .where(UserModel.id == user.id.value)
        .execution_options(populate_existing=True)
    )
    model = result.scalar_one()

    assert model.last_modification_time is not None
    assert model.last_modification_time.tzinfo is not None
    assert (
        model.last_modification_time.tzinfo.utcoffset(model.last_modification_time)
        is not None
    )


@pytest.mark.asyncio
async def test_last_modification_time_updates_on_change(
    uow: SqlAlchemyUnitOfWork,
    user_factory: type[UserFactory],
    db_session: AsyncSession,
) -> None:
    """Asserts updates bump the last modification timestamp."""
    user = user_factory.build()

    async with uow:
        await uow.users.add(user)
        await uow.commit()

    result = await db_session.execute(
        select(UserModel)
        .where(UserModel.id == user.id.value)
        .execution_options(populate_existing=True)
    )
    model = result.scalar_one()
    initial_time = model.last_modification_time

    await asyncio.sleep(0.01)

    user.rotate_credentials(
        current_authentication_verifier=user.authentication_verifier,
        new_salt=MasterPasswordSalt(value=base64.b64encode(b"E" * 32).decode()),
        new_authentication_verifier=AuthenticationVerifier(value="E" * 42 + "A="),
        new_kdf_configuration=KdfConfiguration(
            algorithm="argon2id", memory_kb=65536, iterations=3, parallelism=4
        ),
    )

    async with uow:
        await uow.users.update(user)
        await uow.commit()

    result = await db_session.execute(
        select(UserModel)
        .where(UserModel.id == user.id.value)
        .execution_options(populate_existing=True)
    )
    updated_model = result.scalar_one()

    assert updated_model.last_modification_time > initial_time


@pytest.mark.asyncio
async def test_save_without_commit_does_not_persist(
    uow: SqlAlchemyUnitOfWork,
    user_factory: type[UserFactory],
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """Asserts data is not committed unless commit() is called explicitly."""
    user = user_factory.build()

    async with uow:
        await uow.users.add(user)

    verification_uow = SqlAlchemyUnitOfWork(session_factory=session_factory)
    async with verification_uow:
        retrieved_user = await verification_uow.users.find_by_id(user.id)

    assert retrieved_user is None


@pytest.mark.asyncio
async def test_unique_violation_rolls_back_and_allows_retry(
    uow: SqlAlchemyUnitOfWork,
    user_factory: type[UserFactory],
) -> None:
    """Asserts a deterministic unique-constraint failure rolls back cleanly."""
    test_username_index = "MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8="
    user = user_factory.build(
        user_id="018e6d2a-4f51-7000-8000-000000000010",
        username_index=test_username_index,
    )

    async with uow:
        await uow.users.add(user)
        await uow.commit()

    duplicate = user_factory.build(
        user_id="018e6d2a-4f51-7000-8000-000000000011",
        username_index=user.username_index.value,
    )

    with pytest.raises(UserAlreadyExistsError):  # noqa: PT012
        async with uow:
            await uow.users.add(duplicate)
            await uow.commit()

    test_username_index_retry = "ziciPa56GT7tKXHt5xua255MCsQAAjsFQEQFfWcZyUU="

    retry_user = user_factory.build(
        user_id="018e6d2a-4f51-7000-8000-000000000012",
        username_index=test_username_index_retry,
    )

    async with uow:
        await uow.users.add(retry_user)
        await uow.commit()

    async with uow:
        retrieved = await uow.users.find_by_id(retry_user.id)

    assert retrieved is not None
    assert retrieved.id == retry_user.id


@pytest.mark.asyncio
async def test_find_by_username_index_returns_pure_domain_entity(
    uow: SqlAlchemyUnitOfWork,
    user_factory: type[UserFactory],
) -> None:
    """Asserts retrieval by username index rehydrates the domain entity."""
    test_username_index = "ziciPa56GT7tKXHt5xua255MCsQAAjsFQEQFfWcZyUU="
    user = user_factory.build(username_index=test_username_index)

    async with uow:
        await uow.users.add(user)
        await uow.commit()

    async with uow:
        retrieved_user = await uow.users.find_by_username_index(user.username_index)

    assert retrieved_user is not None
    assert retrieved_user.id == user.id
    assert retrieved_user.version == user.version


@pytest.mark.asyncio
async def test_find_by_id_returns_none_if_not_found(
    uow: SqlAlchemyUnitOfWork,
    user_factory: type[UserFactory],
) -> None:
    """Asserts retrieving a missing User returns None."""
    user = user_factory.build()

    async with uow:
        retrieved_user = await uow.users.find_by_id(user.id)

    assert retrieved_user is None


@pytest.mark.asyncio
async def test_prevent_duplicate_canonical_usernames(
    uow: SqlAlchemyUnitOfWork,
    user_factory: type[UserFactory],
) -> None:
    """
    Asserts trying to persist two Users with identically canonicalized usernames
    translates raw IntegrityError into the clean domain UserAlreadyExistsError.
    """

    username_index = "MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8="

    user1 = user_factory.build(
        user_id="018e6d2a4f5170008000000000000001", username_index=username_index
    )
    user2 = user_factory.build(
        user_id="018e6d2a4f5170008000000000000002", username_index=username_index
    )

    async with uow:
        await uow.users.add(user1)
        await uow.commit()

    with pytest.raises(UserAlreadyExistsError) as error_info:  # noqa: PT012
        async with uow:
            await uow.users.add(user2)
            await uow.commit()

    full_traceback = "".join(traceback.format_exception(error_info.value))
    assert username_index not in full_traceback


@pytest.mark.asyncio
async def test_update_to_a_taken_username_index_raises_user_already_exists(
    uow: SqlAlchemyUnitOfWork,
    user_factory: type[UserFactory],
) -> None:
    """Asserts the update path translates the username unique violation too."""
    taken_index = "MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8="
    owner = user_factory.build(
        user_id="018e6d2a4f5170008000000000000003", username_index=taken_index
    )
    other = user_factory.build(
        user_id="018e6d2a4f5170008000000000000004",
        username_index="ziciPa56GT7tKXHt5xua255MCsQAAjsFQEQFfWcZyUU=",
    )

    async with uow:
        await uow.users.add(owner)
        await uow.users.add(other)
        await uow.commit()

    other_with_taken_index = user_factory.build(
        user_id=other.id, username_index=taken_index
    )
    _rotate_credentials_times(other_with_taken_index, times=1, seed=100)

    with pytest.raises(UserAlreadyExistsError):  # noqa: PT012
        async with uow:
            await uow.users.update(other_with_taken_index)
            await uow.commit()


@pytest.mark.asyncio
async def test_other_integrity_errors_are_not_reported_as_an_existing_username(
    uow: SqlAlchemyUnitOfWork,
    user_factory: type[UserFactory],
) -> None:
    """Asserts a violated primary key is re-raised unchanged, not mistranslated."""
    user = user_factory.build(
        username_index="MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8="
    )
    same_id_other_username = user_factory.build(
        user_id=user.id,
        username_index="ziciPa56GT7tKXHt5xua255MCsQAAjsFQEQFfWcZyUU=",
    )

    async with uow:
        await uow.users.add(user)
        await uow.commit()

    with pytest.raises(IntegrityError):  # noqa: PT012
        async with uow:
            await uow.users.add(same_id_other_username)
            await uow.commit()


@pytest.mark.asyncio
async def test_uow_rollback_prevents_persistence(
    uow: SqlAlchemyUnitOfWork,
    user_factory: type[UserFactory],
) -> None:
    """Asserts that raising an exception inside UOW rolls back the transaction."""
    user = user_factory.build()

    with pytest.raises(ValueError, match="fail"):  # noqa: PT012
        async with uow:
            await uow.users.add(user)
            raise ValueError("fail")

    async with uow:
        retrieved_user = await uow.users.find_by_id(user.id)

    assert retrieved_user is None


@pytest.mark.asyncio
async def test_update_existing_user(
    uow: SqlAlchemyUnitOfWork,
    user_factory: type[UserFactory],
) -> None:
    """Asserts that calling update on a persisted user updates their record."""
    user = user_factory.build()
    original_version = user.version

    async with uow:
        await uow.users.add(user)
        await uow.commit()

    new_salt = MasterPasswordSalt(value=base64.b64encode(b"C" * 32).decode())
    new_verifier = AuthenticationVerifier(value="F" * 42 + "A=")
    new_kdf = KdfConfiguration(
        algorithm="argon2id", memory_kb=128000, iterations=4, parallelism=4
    )

    user.rotate_credentials(
        current_authentication_verifier=user.authentication_verifier,
        new_salt=new_salt,
        new_authentication_verifier=new_verifier,
        new_kdf_configuration=new_kdf,
    )

    assert user.version == original_version.next_version()

    async with uow:
        await uow.users.update(user)
        await uow.commit()

    async with uow:
        updated_user = await uow.users.find_by_id(user.id)

    assert updated_user is not None
    assert updated_user.salt == new_salt
    assert updated_user.authentication_verifier == new_verifier
    assert updated_user.kdf_configuration == new_kdf
    assert updated_user.version == user.version


@pytest.mark.asyncio
async def test_find_by_id_reports_invalid_stored_row_as_corrupted(
    uow: SqlAlchemyUnitOfWork,
    user_factory: type[UserFactory],
    corrupt_user_record: Callable[[UserId], Awaitable[None]],
) -> None:
    """Asserts a stored row that breaks domain rules is reported as corrupted."""
    user = user_factory.build()
    async with uow:
        await uow.users.add(user)
        await uow.commit()
    await corrupt_user_record(user.id)

    with pytest.raises(CorruptedRecordError) as error_info:
        async with uow:
            await uow.users.find_by_id(user.id)

    assert isinstance(error_info.value.__cause__, DomainValidationError)
    assert str(user.id.value) in str(error_info.value)
    for sensitive_value in sensitive_values(user):
        assert sensitive_value not in str(error_info.value)


@pytest.mark.asyncio
async def test_find_by_username_index_reports_invalid_stored_row_as_corrupted(
    uow: SqlAlchemyUnitOfWork,
    user_factory: type[UserFactory],
    corrupt_user_record: Callable[[UserId], Awaitable[None]],
) -> None:
    """Asserts a stored row that breaks domain rules is reported as corrupted."""
    user = user_factory.build()
    async with uow:
        await uow.users.add(user)
        await uow.commit()
    await corrupt_user_record(user.id)

    with pytest.raises(CorruptedRecordError) as error_info:
        async with uow:
            await uow.users.find_by_username_index(user.username_index)

    assert isinstance(error_info.value.__cause__, DomainValidationError)
    assert str(user.id.value) in str(error_info.value)
    for sensitive_value in sensitive_values(user):
        assert sensitive_value not in str(error_info.value)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("parameter", "json_value"),
    [
        ("iterations", "3.5"),
        ("parallelism", "true"),
        ("memory_kb", '"x"'),
    ],
    ids=["fractional-float", "boolean", "non-numeric-string"],
)
async def test_find_by_id_reports_wrongly_typed_stored_kdf_parameter_as_corrupted(
    uow: SqlAlchemyUnitOfWork,
    user_factory: type[UserFactory],
    overwrite_stored_kdf_parameter: Callable[[UserId, str, str], Awaitable[None]],
    parameter: str,
    json_value: str,
) -> None:
    """Asserts a stored KDF parameter of the wrong type is reported as corrupted.

    The parameter is not coerced to a valid value.
    """
    user = user_factory.build()
    async with uow:
        await uow.users.add(user)
        await uow.commit()
    await overwrite_stored_kdf_parameter(user.id, parameter, json_value)

    with pytest.raises(CorruptedRecordError) as error_info:
        async with uow:
            await uow.users.find_by_id(user.id)

    assert isinstance(error_info.value.__cause__, KdfConfigurationValidationError)
    assert str(user.id.value) in str(error_info.value)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "json_value",
    [
        '{"algorithm": "argon2id", "memory_kb": 65536, "parallelism": 4}',
        "[]",
        '"argon2id"',
        "null",
    ],
    ids=["missing-key", "array", "string", "json-null"],
)
async def test_find_by_id_reports_malformed_stored_kdf_configuration_as_corrupted(
    uow: SqlAlchemyUnitOfWork,
    user_factory: type[UserFactory],
    overwrite_stored_kdf_configuration: Callable[[UserId, str], Awaitable[None]],
    json_value: str,
) -> None:
    """Asserts a stored KDF configuration of the wrong shape is reported corrupted."""
    user = user_factory.build()
    async with uow:
        await uow.users.add(user)
        await uow.commit()
    await overwrite_stored_kdf_configuration(user.id, json_value)

    with pytest.raises(CorruptedRecordError) as error_info:
        async with uow:
            await uow.users.find_by_id(user.id)

    assert str(user.id.value) in str(error_info.value)


@pytest.mark.asyncio
async def test_find_by_id_accepts_extra_keys_in_stored_kdf_configuration(
    uow: SqlAlchemyUnitOfWork,
    user_factory: type[UserFactory],
    overwrite_stored_kdf_configuration: Callable[[UserId, str], Awaitable[None]],
) -> None:
    """Asserts extra keys in a stored KDF configuration are not corruption."""
    user = user_factory.build()
    async with uow:
        await uow.users.add(user)
        await uow.commit()
    configuration = user.kdf_configuration
    await overwrite_stored_kdf_configuration(
        user.id,
        json.dumps({
            "algorithm": configuration.algorithm,
            "memory_kb": configuration.memory_kb,
            "iterations": configuration.iterations,
            "parallelism": configuration.parallelism,
            "future": 1,
        }),
    )

    async with uow:
        loaded = await uow.users.find_by_id(user.id)

    assert loaded is not None
    assert loaded.kdf_configuration == user.kdf_configuration


@pytest.mark.asyncio
async def test_concurrent_updates_raise_conflict(
    session_factory: async_sessionmaker[AsyncSession],
    user_factory: type[UserFactory],
) -> None:
    """Asserts concurrent updates surface as a UserConcurrencyError."""
    uow_setup = SqlAlchemyUnitOfWork(session_factory=session_factory)
    user = user_factory.build()
    async with uow_setup:
        await uow_setup.users.add(user)
        await uow_setup.commit()

    uow_a = SqlAlchemyUnitOfWork(session_factory=session_factory)
    uow_b = SqlAlchemyUnitOfWork(session_factory=session_factory)

    async with uow_a:
        user_a = await uow_a.users.find_by_id(user.id)

    async with uow_b:
        user_b = await uow_b.users.find_by_id(user.id)

    assert user_a is not None
    assert user_b is not None
    assert user_a.version == AggregateVersion(1)
    assert user_b.version == AggregateVersion(1)

    user_a.rotate_credentials(
        current_authentication_verifier=user_a.authentication_verifier,
        new_salt=MasterPasswordSalt(value=base64.b64encode(b"C" * 32).decode()),
        new_authentication_verifier=AuthenticationVerifier(value="G" * 42 + "A="),
        new_kdf_configuration=KdfConfiguration(
            algorithm="argon2id", memory_kb=65536, iterations=3, parallelism=4
        ),
    )

    async with uow_a:
        await uow_a.users.update(user_a)
        await uow_a.commit()

    user_b.rotate_credentials(
        current_authentication_verifier=user_b.authentication_verifier,
        new_salt=MasterPasswordSalt(value=base64.b64encode(b"D" * 32).decode()),
        new_authentication_verifier=AuthenticationVerifier(value="H" * 42 + "A="),
        new_kdf_configuration=KdfConfiguration(
            algorithm="argon2id", memory_kb=65536, iterations=3, parallelism=4
        ),
    )

    async def _test_update_b() -> None:
        async with uow_b:
            await uow_b.users.update(user_b)
            await uow_b.commit()

    with pytest.raises(UserConcurrencyError):
        await _test_update_b()


def _rotate_credentials_times(user: User, times: int, seed: int) -> None:
    """Rotate the credentials several times, bumping the version on each rotation.

    The seed makes the resulting verifiers of two writers differ.
    """
    for rotation in range(times):
        user.rotate_credentials(
            current_authentication_verifier=user.authentication_verifier,
            new_salt=MasterPasswordSalt(
                value=base64.b64encode(bytes([seed + rotation]) * 32).decode()
            ),
            new_authentication_verifier=AuthenticationVerifier(
                value=base64.b64encode(bytes([seed + rotation]) * 32).decode()
            ),
            new_kdf_configuration=KdfConfiguration(
                algorithm="argon2id", memory_kb=65536, iterations=3, parallelism=4
            ),
        )


@pytest.mark.asyncio
async def test_update_after_several_changes_is_not_a_conflict(
    uow: SqlAlchemyUnitOfWork,
    user_factory: type[UserFactory],
) -> None:
    """Asserts an update is accepted however many times the version was bumped."""
    user = user_factory.build()
    async with uow:
        await uow.users.add(user)
        await uow.commit()

    async with uow:
        loaded_user = await uow.users.find_by_id(user.id)
        assert loaded_user is not None
        _rotate_credentials_times(loaded_user, times=2, seed=100)
        await uow.users.update(loaded_user)
        await uow.commit()

    async with uow:
        stored_user = await uow.users.find_by_id(user.id)

    assert stored_user is not None
    assert stored_user.version == AggregateVersion(3)
    assert stored_user.authentication_verifier == loaded_user.authentication_verifier


@pytest.mark.asyncio
async def test_stale_update_is_rejected_however_many_times_it_bumped_the_version(
    session_factory: async_sessionmaker[AsyncSession],
    user_factory: type[UserFactory],
) -> None:
    """Asserts a stale writer cannot overwrite a newer row by bumping more often."""
    user = user_factory.build()
    async with SqlAlchemyUnitOfWork(session_factory=session_factory) as uow_setup:
        await uow_setup.users.add(user)
        await uow_setup.commit()

    uow_winner = SqlAlchemyUnitOfWork(session_factory=session_factory)
    uow_stale = SqlAlchemyUnitOfWork(session_factory=session_factory)
    async with uow_winner:
        winner = await uow_winner.users.find_by_id(user.id)
    async with uow_stale:
        stale = await uow_stale.users.find_by_id(user.id)
    assert winner is not None
    assert stale is not None

    _rotate_credentials_times(winner, times=1, seed=100)
    async with uow_winner:
        await uow_winner.users.update(winner)
        await uow_winner.commit()

    _rotate_credentials_times(stale, times=2, seed=200)
    with pytest.raises(UserConcurrencyError):  # noqa: PT012
        async with uow_stale:
            await uow_stale.users.update(stale)
            await uow_stale.commit()

    async with uow_winner:
        stored_user = await uow_winner.users.find_by_id(user.id)
    assert stored_user is not None
    assert stored_user.version == AggregateVersion(2)
    assert stored_user.authentication_verifier == winner.authentication_verifier


@pytest.mark.asyncio
async def test_find_by_id_for_update_returns_none_if_not_found(
    uow: SqlAlchemyUnitOfWork,
    user_factory: type[UserFactory],
) -> None:
    """Asserts a reserving read of a missing user returns None."""
    user = user_factory.build()

    async with uow:
        retrieved_user = await uow.users.find_by_id_for_update(user.id)

    assert retrieved_user is None


@pytest.mark.asyncio
async def test_find_by_username_index_for_update_returns_none_if_not_found(
    uow: SqlAlchemyUnitOfWork,
    user_factory: type[UserFactory],
) -> None:
    """Asserts a reserving read of a missing username index returns None."""
    user = user_factory.build()

    async with uow:
        retrieved_user = await uow.users.find_by_username_index_for_update(
            user.username_index
        )

    assert retrieved_user is None


@pytest.mark.asyncio
async def test_a_reservation_ends_with_a_rollback(
    committing_session_factory: async_sessionmaker[AsyncSession],
    user_factory: type[UserFactory],
) -> None:
    """A unit of work that ends without committing leaves the user free to reserve.

    Failed logins and rotations roll back, so they must not keep the user reserved.
    The engine's lock timeout turns a reservation that outlives its unit of work
    into an error instead of a hang.
    """
    user = user_factory.build()
    async with SqlAlchemyUnitOfWork(session_factory=committing_session_factory) as uow:
        await uow.users.add(user)
        await uow.commit()

    try:
        async with SqlAlchemyUnitOfWork(
            session_factory=committing_session_factory
        ) as abandoning_uow:
            await abandoning_uow.users.find_by_id_for_update(user.id)

        async with SqlAlchemyUnitOfWork(
            session_factory=committing_session_factory
        ) as next_uow:
            reserved = await next_uow.users.find_by_id_for_update(user.id)

        assert reserved is not None
    finally:
        async with committing_session_factory() as db_session:
            await db_session.execute(
                delete(UserModel).where(UserModel.id == user.id.value)
            )
            await db_session.commit()
