"""Integration tests of user persistence through the Unit of Work."""

import asyncio
import base64
import json
import traceback
from collections.abc import Awaitable, Callable
from uuid import UUID

import pytest
from sqlalchemy import select, text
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
from babylon.auth.infrastructure.database.uow import (
    SqlAlchemyUnitOfWork,
    UnitOfWorkNotEnteredError,
    UnitOfWorkSessionNotInitializedError,
)
from babylon.shared.domain.exceptions import DomainValidationError
from babylon.shared.infrastructure.database.exceptions import CorruptedRecordError

from .factories import (
    NEWLINE_IN_PLACE_OF_PADDING,
    OTHER_USER_ID,
    OTHER_USERNAME_INDEX,
    UserFactory,
)
from .persistence import store_user

type _FindUser = Callable[[SqlAlchemyUnitOfWork, User], Awaitable[User | None]]

_USER_FINDERS: dict[str, _FindUser] = {
    "find_by_id": lambda uow, user: uow.users.find_by_id(user.id),
    "find_by_id_for_update": lambda uow, user: uow.users.find_by_id_for_update(user.id),
    "find_by_username_index": lambda uow, user: uow.users.find_by_username_index(
        user.username_index
    ),
    "find_by_username_index_for_update": lambda uow, user: (
        uow.users.find_by_username_index_for_update(user.username_index)
    ),
}


@pytest.mark.parametrize("find_user", _USER_FINDERS.values(), ids=_USER_FINDERS.keys())
async def test_a_stored_user_is_found_with_every_field(
    uow: SqlAlchemyUnitOfWork, find_user: _FindUser
) -> None:
    user = UserFactory.build(
        version=2,
        kdf_configuration=KdfConfiguration(
            algorithm="argon2id", memory_kb=128000, iterations=5, parallelism=2
        ),
    )
    await store_user(uow, user)

    async with uow:
        found = await find_user(uow, user)

    assert found is not None
    assert found.id == user.id
    assert found.username_index == user.username_index
    assert found.salt == user.salt
    assert found.authentication_verifier == user.authentication_verifier
    assert found.kdf_configuration == user.kdf_configuration
    assert found.version == user.version


@pytest.mark.parametrize("find_user", _USER_FINDERS.values(), ids=_USER_FINDERS.keys())
async def test_an_unknown_user_is_not_found_among_others(
    uow: SqlAlchemyUnitOfWork, find_user: _FindUser
) -> None:
    await store_user(
        uow,
        UserFactory.build(user_id=OTHER_USER_ID, username_index=OTHER_USERNAME_INDEX),
    )
    unknown = UserFactory.build()

    async with uow:
        found = await find_user(uow, unknown)

    assert found is None


async def test_a_new_user_gets_a_timezone_aware_modification_time(
    uow: SqlAlchemyUnitOfWork,
    db_session: AsyncSession,
) -> None:
    user = UserFactory.build()

    async with uow:
        await uow.users.add(user)
        await uow.commit()

    result = await db_session.execute(
        select(UserModel)
        .where(UserModel.id == user.id.value)
        .execution_options(populate_existing=True)
    )
    model = result.scalar_one()

    assert model.last_modification_time.utcoffset() is not None


async def test_an_update_moves_the_modification_time_forward(
    uow: SqlAlchemyUnitOfWork,
    db_session: AsyncSession,
) -> None:
    user = UserFactory.build()

    await store_user(uow, user)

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
        new_salt=user.salt,
        new_authentication_verifier=AuthenticationVerifier(value="G" * 42 + "A="),
        new_kdf_configuration=user.kdf_configuration,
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


async def test_an_added_user_is_discarded_on_a_normal_exit_without_commit(
    uow: SqlAlchemyUnitOfWork,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    user = UserFactory.build()

    async with uow:
        await uow.users.add(user)

    verification_uow = SqlAlchemyUnitOfWork(session_factory=session_factory)
    async with verification_uow:
        retrieved_user = await verification_uow.users.find_by_id(user.id)

    assert retrieved_user is None


async def test_a_unit_of_work_can_be_used_again_after_a_taken_username(
    uow: SqlAlchemyUnitOfWork,
) -> None:
    user = UserFactory.build(user_id="018e6d2a-4f51-7000-8000-000000000010")

    await store_user(uow, user)

    duplicate = UserFactory.build(
        user_id="018e6d2a-4f51-7000-8000-000000000011",
        username_index=user.username_index,
    )

    with pytest.raises(UserAlreadyExistsError):
        async with uow:
            await uow.users.add(duplicate)

    retry_user = UserFactory.build(
        user_id="018e6d2a-4f51-7000-8000-000000000012",
        username_index=OTHER_USERNAME_INDEX,
    )

    async with uow:
        await uow.users.add(retry_user)
        await uow.commit()

    async with uow:
        retrieved = await uow.users.find_by_id(retry_user.id)

    assert retrieved is not None
    assert retrieved.id == retry_user.id


async def test_adding_a_user_with_a_taken_username_is_rejected(
    uow: SqlAlchemyUnitOfWork,
) -> None:
    owner = UserFactory.build()
    duplicate = UserFactory.build(
        user_id=OTHER_USER_ID, username_index=owner.username_index
    )

    await store_user(uow, owner)

    with pytest.raises(UserAlreadyExistsError) as error_info:
        async with uow:
            await uow.users.add(duplicate)

    full_traceback = "".join(traceback.format_exception(error_info.value))
    assert owner.username_index.value not in full_traceback


async def test_updating_a_user_to_a_taken_username_is_rejected(
    uow: SqlAlchemyUnitOfWork,
) -> None:
    owner = UserFactory.build()
    other = UserFactory.build(
        user_id=OTHER_USER_ID, username_index=OTHER_USERNAME_INDEX
    )

    await store_user(uow, owner)
    await store_user(uow, other)

    other_with_taken_index = UserFactory.build(
        user_id=other.id, username_index=owner.username_index
    )
    other_with_taken_index.rotate_credentials(
        current_authentication_verifier=other_with_taken_index.authentication_verifier,
        new_salt=other_with_taken_index.salt,
        new_authentication_verifier=AuthenticationVerifier(value="G" * 42 + "A="),
        new_kdf_configuration=other_with_taken_index.kdf_configuration,
    )

    with pytest.raises(UserAlreadyExistsError) as error_info:
        async with uow:
            await uow.users.update(other_with_taken_index)

    full_traceback = "".join(traceback.format_exception(error_info.value))
    assert owner.username_index.value not in full_traceback


async def test_a_duplicate_user_id_is_not_reported_as_a_taken_username(
    uow: SqlAlchemyUnitOfWork,
) -> None:
    """The database raises the same class of error for every violated constraint."""
    user = UserFactory.build()
    same_id_other_username = UserFactory.build(
        user_id=user.id,
        username_index=OTHER_USERNAME_INDEX,
    )

    await store_user(uow, user)

    with pytest.raises(IntegrityError):
        async with uow:
            await uow.users.add(same_id_other_username)


async def test_an_added_user_is_discarded_on_an_exit_by_exception(
    uow: SqlAlchemyUnitOfWork,
) -> None:
    user = UserFactory.build()

    async def add_and_fail() -> None:
        async with uow:
            await uow.users.add(user)
            raise ValueError("fail")

    with pytest.raises(ValueError, match="fail"):
        await add_and_fail()

    async with uow:
        retrieved_user = await uow.users.find_by_id(user.id)

    assert retrieved_user is None


async def test_an_updated_user_is_stored_with_its_new_credentials(
    uow: SqlAlchemyUnitOfWork,
) -> None:
    user = UserFactory.build()
    original_version = user.version

    await store_user(uow, user)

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


@pytest.mark.parametrize("find_user", _USER_FINDERS.values(), ids=_USER_FINDERS.keys())
async def test_every_finder_reports_a_corrupted_user(
    uow: SqlAlchemyUnitOfWork,
    corrupt_user_record: Callable[[UserId], Awaitable[None]],
    find_user: _FindUser,
) -> None:
    user = UserFactory.build()
    await store_user(uow, user)
    await corrupt_user_record(user.id)

    with pytest.raises(CorruptedRecordError) as error_info:
        async with uow:
            await find_user(uow, user)

    assert isinstance(error_info.value.__cause__, DomainValidationError)
    # Compared as a whole, so that no stored value can be added to it.
    assert (
        str(error_info.value)
        == f"Persisted User '{user.id.value}' violates domain rules."
    )


# Each value is one that a lenient read could accept or repair. A malformed index cannot
# be searched for, and neither can an id of another version, so each case uses a finder
# that reaches its record. Each statement returns the id the record now has, which the
# message names, and the value stored.
@pytest.mark.parametrize(
    ("corruption", "bad_value", "find_user"),
    [
        pytest.param(
            "UPDATE users SET id = :bad_value WHERE id = :id RETURNING id, id",
            UUID("018e6c4e-5e13-4fa3-aecd-8c4cc87ed165"),
            _USER_FINDERS["find_by_username_index"],
            id="id-not-a-uuid7",
        ),
        pytest.param(
            "UPDATE users SET username_index = :bad_value WHERE id = :id "
            "RETURNING id, username_index",
            NEWLINE_IN_PLACE_OF_PADDING,
            _USER_FINDERS["find_by_id"],
            id="username-index-with-a-newline",
        ),
        pytest.param(
            "UPDATE users SET salt = :bad_value WHERE id = :id RETURNING id, salt",
            b"B" * 31,
            _USER_FINDERS["find_by_id"],
            id="salt-one-byte-short",
        ),
        pytest.param(
            "UPDATE users SET salt = :bad_value WHERE id = :id RETURNING id, salt",
            b"B" * 33,
            _USER_FINDERS["find_by_id"],
            id="salt-one-byte-long",
        ),
        pytest.param(
            "UPDATE users SET authentication_verifier = :bad_value WHERE id = :id "
            "RETURNING id, authentication_verifier",
            NEWLINE_IN_PLACE_OF_PADDING,
            _USER_FINDERS["find_by_id"],
            id="verifier-with-a-newline",
        ),
        pytest.param(
            "UPDATE users SET kdf_configuration = jsonb_set(kdf_configuration, "
            "'{algorithm}', to_jsonb(CAST(:bad_value AS text))) WHERE id = :id "
            "RETURNING id, kdf_configuration ->> 'algorithm'",
            "Argon2id",
            _USER_FINDERS["find_by_id"],
            id="kdf-algorithm-in-another-case",
        ),
    ],
)
async def test_a_corrupted_column_of_a_user_is_reported_and_never_repaired(
    uow: SqlAlchemyUnitOfWork,
    session_factory: async_sessionmaker[AsyncSession],
    corruption: str,
    bad_value: UUID | str | bytes,
    find_user: _FindUser,
) -> None:
    user = UserFactory.build()
    await store_user(uow, user)
    async with session_factory() as db_session:
        result = await db_session.execute(
            text(corruption), {"id": user.id.value, "bad_value": bad_value}
        )
        record_id, stored_value = result.one()
        await db_session.commit()
    # A value the database had already changed would not test how it is read.
    assert stored_value == bad_value

    with pytest.raises(CorruptedRecordError) as error_info:
        async with uow:
            await find_user(uow, user)

    assert isinstance(error_info.value.__cause__, DomainValidationError)
    assert (
        str(error_info.value) == f"Persisted User '{record_id}' violates domain rules."
    )


@pytest.mark.parametrize(
    ("parameter", "json_value"),
    [
        ("iterations", "3.5"),
        ("parallelism", "true"),
        ("memory_kb", '"x"'),
    ],
    ids=["fractional-float", "boolean", "non-numeric-string"],
)
async def test_a_stored_kdf_parameter_of_the_wrong_type_is_reported_and_not_converted(
    uow: SqlAlchemyUnitOfWork,
    overwrite_stored_kdf_parameter: Callable[[UserId, str, str], Awaitable[None]],
    parameter: str,
    json_value: str,
) -> None:
    user = UserFactory.build()
    await store_user(uow, user)
    await overwrite_stored_kdf_parameter(user.id, parameter, json_value)

    with pytest.raises(CorruptedRecordError) as error_info:
        async with uow:
            await uow.users.find_by_id(user.id)

    assert isinstance(error_info.value.__cause__, KdfConfigurationValidationError)
    assert (
        str(error_info.value)
        == f"Persisted User '{user.id.value}' violates domain rules."
    )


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
async def test_a_stored_kdf_configuration_of_the_wrong_shape_is_reported(
    uow: SqlAlchemyUnitOfWork,
    overwrite_stored_kdf_configuration: Callable[[UserId, str], Awaitable[None]],
    json_value: str,
) -> None:
    user = UserFactory.build()
    await store_user(uow, user)
    await overwrite_stored_kdf_configuration(user.id, json_value)

    with pytest.raises(CorruptedRecordError) as error_info:
        async with uow:
            await uow.users.find_by_id(user.id)

    assert (
        str(error_info.value)
        == f"Persisted User '{user.id.value}' violates domain rules."
    )


async def test_extra_keys_in_a_stored_kdf_configuration_are_accepted(
    uow: SqlAlchemyUnitOfWork,
    overwrite_stored_kdf_configuration: Callable[[UserId, str], Awaitable[None]],
) -> None:
    user = UserFactory.build()
    await store_user(uow, user)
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


async def test_an_update_of_a_user_changed_since_it_was_loaded_is_a_conflict(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    user = UserFactory.build()
    await store_user(SqlAlchemyUnitOfWork(session_factory=session_factory), user)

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
        new_salt=user_a.salt,
        new_authentication_verifier=AuthenticationVerifier(value="G" * 42 + "A="),
        new_kdf_configuration=user_a.kdf_configuration,
    )

    async with uow_a:
        await uow_a.users.update(user_a)
        await uow_a.commit()

    user_b.rotate_credentials(
        current_authentication_verifier=user_b.authentication_verifier,
        new_salt=user_b.salt,
        new_authentication_verifier=AuthenticationVerifier(value="H" * 42 + "A="),
        new_kdf_configuration=user_b.kdf_configuration,
    )

    with pytest.raises(UserConcurrencyError):
        async with uow_b:
            await uow_b.users.update(user_b)


async def test_an_update_after_several_changes_is_not_a_conflict(
    uow: SqlAlchemyUnitOfWork,
) -> None:
    """The stored version is compared with the loaded one, not with the previous one."""
    user = UserFactory.build()
    await store_user(uow, user)

    async with uow:
        loaded_user = await uow.users.find_by_id(user.id)
        assert loaded_user is not None
        for new_verifier in ("G" * 42 + "A=", "H" * 42 + "A="):
            loaded_user.rotate_credentials(
                current_authentication_verifier=loaded_user.authentication_verifier,
                new_salt=loaded_user.salt,
                new_authentication_verifier=AuthenticationVerifier(value=new_verifier),
                new_kdf_configuration=loaded_user.kdf_configuration,
            )
        await uow.users.update(loaded_user)
        await uow.commit()

    async with uow:
        stored_user = await uow.users.find_by_id(user.id)

    assert stored_user is not None
    assert stored_user.version == AggregateVersion(3)
    assert stored_user.authentication_verifier == loaded_user.authentication_verifier


async def test_a_stale_update_is_a_conflict_however_many_times_it_bumped_the_version(
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    """A stale writer cannot pass for a newer one by bumping more often."""
    user = UserFactory.build()
    await store_user(SqlAlchemyUnitOfWork(session_factory=session_factory), user)

    uow_winner = SqlAlchemyUnitOfWork(session_factory=session_factory)
    uow_stale = SqlAlchemyUnitOfWork(session_factory=session_factory)
    async with uow_winner:
        winner = await uow_winner.users.find_by_id(user.id)
    async with uow_stale:
        stale = await uow_stale.users.find_by_id(user.id)
    assert winner is not None
    assert stale is not None

    winner.rotate_credentials(
        current_authentication_verifier=winner.authentication_verifier,
        new_salt=winner.salt,
        new_authentication_verifier=AuthenticationVerifier(value="G" * 42 + "A="),
        new_kdf_configuration=winner.kdf_configuration,
    )
    async with uow_winner:
        await uow_winner.users.update(winner)
        await uow_winner.commit()

    for new_verifier in ("H" * 42 + "A=", "I" * 42 + "A="):
        stale.rotate_credentials(
            current_authentication_verifier=stale.authentication_verifier,
            new_salt=stale.salt,
            new_authentication_verifier=AuthenticationVerifier(value=new_verifier),
            new_kdf_configuration=stale.kdf_configuration,
        )
    with pytest.raises(UserConcurrencyError):
        async with uow_stale:
            await uow_stale.users.update(stale)

    async with uow_winner:
        stored_user = await uow_winner.users.find_by_id(user.id)
    assert stored_user is not None
    assert stored_user.version == AggregateVersion(2)
    assert stored_user.authentication_verifier == winner.authentication_verifier


async def test_updating_a_user_that_no_longer_exists_is_a_conflict(
    uow: SqlAlchemyUnitOfWork,
    session_factory: async_sessionmaker[AsyncSession],
) -> None:
    user = UserFactory.build()
    await store_user(uow, user)
    async with session_factory() as db_session:
        await db_session.execute(
            text("DELETE FROM users WHERE id = :id"), {"id": user.id.value}
        )
        await db_session.commit()
    async with uow:
        assert await uow.users.find_by_id(user.id) is None

    user.rotate_credentials(
        current_authentication_verifier=user.authentication_verifier,
        new_salt=user.salt,
        new_authentication_verifier=AuthenticationVerifier(value="G" * 42 + "A="),
        new_kdf_configuration=user.kdf_configuration,
    )

    with pytest.raises(UserConcurrencyError):
        async with uow:
            await uow.users.update(user)


async def test_a_reservation_ends_with_a_rollback(
    committing_session_factory: async_sessionmaker[AsyncSession],
    committed_user: User,
) -> None:
    """A unit of work that ends without committing leaves the user free to reserve.

    Failed logins and rotations roll back, so they must not keep the user reserved.
    The engine's lock timeout turns a reservation that outlives its unit of work
    into an error instead of a hang.
    """
    async with SqlAlchemyUnitOfWork(
        session_factory=committing_session_factory
    ) as abandoning_uow:
        await abandoning_uow.users.find_by_id_for_update(committed_user.id)

    async with SqlAlchemyUnitOfWork(
        session_factory=committing_session_factory
    ) as next_uow:
        reserved = await next_uow.users.find_by_id_for_update(committed_user.id)

    assert reserved is not None


def test_the_user_repository_is_not_reachable_before_entry(
    uow: SqlAlchemyUnitOfWork,
) -> None:
    with pytest.raises(UnitOfWorkNotEnteredError):
        _ = uow.users


async def test_the_user_repository_is_not_reachable_after_exit(
    uow: SqlAlchemyUnitOfWork,
) -> None:
    async with uow:
        pass

    with pytest.raises(UnitOfWorkNotEnteredError):
        _ = uow.users


async def test_a_commit_before_entry_is_an_error(uow: SqlAlchemyUnitOfWork) -> None:
    with pytest.raises(UnitOfWorkSessionNotInitializedError):
        await uow.commit()
