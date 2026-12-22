"""SQLAlchemy repository implementation for the User aggregate."""

from __future__ import annotations

import base64
from typing import Final, cast

from sqlalchemy import Select, delete, select, update
from sqlalchemy.exc import IntegrityError, OperationalError, TimeoutError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql import Executable

from babylon.auth.domain.entities import (
    Session,
    User,
)
from babylon.auth.domain.exceptions import (
    UserAlreadyExistsError,
    UserConcurrencyError,
)
from babylon.auth.domain.ports.session_repository import ISessionRepository
from babylon.auth.domain.ports.user_repository import IUserRepository
from babylon.auth.domain.value_objects import (
    AggregateVersion,
    AuthenticationVerifier,
    KdfConfiguration,
    MasterPasswordSalt,
    SessionTokenHash,
    UserId,
    UsernameIndex,
)
from babylon.auth.infrastructure.database.models import (
    USERNAME_INDEX_CONSTRAINT,
    SessionModel,
    UserModel,
)
from babylon.shared.domain.exceptions import DomainValidationError
from babylon.shared.infrastructure.database.exceptions import (
    CorruptedRecordError,
    DatabaseUnavailableError,
)

_UNIQUE_VIOLATION_CODE = "23505"
_KDF_CONFIGURATION_KEYS: Final = frozenset({
    "algorithm",
    "memory_kb",
    "iterations",
    "parallelism",
})


class SqlAlchemyUserRepository(IUserRepository):
    """Async SQLAlchemy adapter for persisting User aggregates."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def add(self, user: User) -> None:
        """Add a new user entity to the repository."""
        model = _domain_to_model(user)
        self._session.add(model)
        try:
            await self._session.flush()
        except IntegrityError as exc:
            if _is_username_index_violation(exc):
                # "from None" keeps the driver error, which carries the duplicate
                # key value, out of tracebacks: it is not shown there, although
                # it stays attached as __context__.
                raise UserAlreadyExistsError() from None
            raise
        except (OperationalError, TimeoutError) as exc:
            raise DatabaseUnavailableError() from exc

    async def update(self, user: User) -> None:
        """Update an existing user entity in the repository."""
        statement = (
            update(UserModel)
            .where(
                UserModel.id == user.id.value,
                UserModel.version == user.original_version.value,
            )
            .values(
                username_index=user.username_index.value,
                salt=base64.b64decode(user.salt.value),
                authentication_verifier=user.authentication_verifier.value,
                kdf_configuration=_serialize_kdf(user.kdf_configuration),
                version=user.version.value,
            )
            .returning(UserModel.id)
        )
        try:
            result = await self._session.execute(statement)
            updated_id = result.scalar_one_or_none()

            if updated_id is None:
                raise UserConcurrencyError(str(user.id.value))

            await self._session.flush()
        except IntegrityError as exc:
            if _is_username_index_violation(exc):
                # "from None" keeps the driver error, which carries the duplicate
                # key value, out of tracebacks: it is not shown there, although
                # it stays attached as __context__.
                raise UserAlreadyExistsError() from None
            raise
        except (OperationalError, TimeoutError) as exc:
            raise DatabaseUnavailableError() from exc

    async def find_by_id(self, id: UserId) -> User | None:
        """Find a single user by their unique identity."""
        try:
            model = await self._session.get(UserModel, id.value)
        except (OperationalError, TimeoutError) as exc:
            raise DatabaseUnavailableError() from exc
        if model is None:
            return None
        return _model_to_domain(model)

    async def find_by_id_for_update(self, id: UserId) -> User | None:
        """Find a single user by their unique identity, reserving their row.

        The reservation is a row lock, explained in ``_find_one_reserving``.
        """
        statement = select(UserModel).where(UserModel.id == id.value)
        return await self._find_one_reserving(statement)

    async def find_by_username_index(
        self, username_index: UsernameIndex
    ) -> User | None:
        """Find a single user by the keyed blind index of their username."""
        statement = select(UserModel).where(
            UserModel.username_index == username_index.value
        )
        return await self._find_one(statement)

    async def find_by_username_index_for_update(
        self, username_index: UsernameIndex
    ) -> User | None:
        """Find a user by username index, reserving their row.

        The reservation is a row lock, explained in ``_find_one_reserving``.
        """
        statement = select(UserModel).where(
            UserModel.username_index == username_index.value
        )
        return await self._find_one_reserving(statement)

    async def _find_one_reserving(
        self, statement: Select[tuple[UserModel]]
    ) -> User | None:
        """Run a user query that locks the row it returns until the transaction ends.

        The lock is ``SELECT ... FOR NO KEY UPDATE``. It is released only by the
        commit or the rollback of the transaction, which is what the port calls the
        end of the unit of work, and an unknown user locks nothing.

        Why this mode:
            ``FOR NO KEY UPDATE`` conflicts with itself, so two reservations of a
            user are serialized, and with every update of the row: the ``UPDATE``
            of ``update`` takes it implicitly, and, since it sets the unique
            ``username_index`` and the table has a ``BEFORE UPDATE`` trigger,
            PostgreSQL takes the stronger ``FOR UPDATE`` mode for it. It is the
            weakest mode that does both. ``FOR UPDATE`` is left to what removes
            the row or changes its id, which no caller does. ``FOR SHARE`` is too
            weak: two units of work can hold it together, both decide on the same
            read, and each then waits for the other to release it before its
            update, which is a deadlock.

        Why the foreign key does not protect by itself:
            Inserting a session takes ``FOR KEY SHARE`` on the user row. That
            happens at the insert, after the login has already decided on the
            credentials it read, and when it has to wait for a rotation it simply
            succeeds once the rotation commits, because the user still exists. The
            session would then outlive the rotation. Only reserving the user at
            the read makes the login wait before deciding.

        Visibility:
            Under READ COMMITTED every statement takes a new snapshot, so the
            statements after the wait see what the other transaction committed,
            such as the session a login inserted, which a rotation then deletes.
            The locked row itself is re-read after the wait, never returned stale.

        Lock order, to stay deadlock-free:
            Every transaction that locks a user row does it as its first
            statement, and the locks on ``sessions`` rows come after it, never
            before. Transactions that touch only sessions (recording a use,
            logout) never lock a user row. So no transaction holds a session row
            while waiting for a user row. Inserting any row that references a
            user locks the user row too, through the foreign key check, and the
            ``UPDATE`` of a rotation conflicts with that lock: such an insert
            belongs after the reservation, never after a lock on ``sessions``.

        Each unit of work has its own database session, so no stale object of the
        identity map can be returned in place of the locked row.
        """
        return await self._find_one(statement.with_for_update(key_share=True))

    async def _find_one(self, statement: Select[tuple[UserModel]]) -> User | None:
        try:
            result = await self._session.execute(statement)
        except (OperationalError, TimeoutError) as exc:
            raise DatabaseUnavailableError() from exc
        model = result.scalar_one_or_none()
        if model is None:
            return None
        return _model_to_domain(model)


class SqlAlchemySessionRepository(ISessionRepository):
    """Async SQLAlchemy adapter for persisting login sessions."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def add(self, session: Session) -> None:
        """Add a new session to the repository."""
        self._session.add(_session_to_model(session))
        try:
            await self._session.flush()
        except (OperationalError, TimeoutError) as exc:
            raise DatabaseUnavailableError() from exc

    async def find_by_token_hash(self, token_hash: SessionTokenHash) -> Session | None:
        """Find a single session by the hash of its token."""
        statement = select(SessionModel).where(
            SessionModel.token_hash == token_hash.value
        )
        try:
            result = await self._session.execute(statement)
        except (OperationalError, TimeoutError) as exc:
            raise DatabaseUnavailableError() from exc
        model = result.scalar_one_or_none()
        if model is None:
            return None
        return _session_model_to_domain(model)

    async def find_all_of_user(self, user_id: UserId) -> list[Session]:
        """Find every session of a user."""
        statement = select(SessionModel).where(SessionModel.user_id == user_id.value)
        try:
            result = await self._session.execute(statement)
        except (OperationalError, TimeoutError) as exc:
            raise DatabaseUnavailableError() from exc
        return [_session_model_to_domain(model) for model in result.scalars()]

    async def record_use(self, session: Session) -> None:
        """Persist the last use time of a session, never moving it backwards."""
        # No versioning: concurrent requests of one session may each record a
        # use, and the latest time must win whatever the order of the writes.
        statement = (
            update(SessionModel)
            .where(
                SessionModel.token_hash == session.token_hash.value,
                SessionModel.last_used_at < session.last_used_at,
            )
            .values(last_used_at=session.last_used_at)
        )
        await self._execute(statement)

    async def delete(self, token_hash: SessionTokenHash) -> None:
        """Delete a single session."""
        await self._execute(
            delete(SessionModel).where(SessionModel.token_hash == token_hash.value)
        )

    async def delete_if_unchanged(self, session: Session) -> None:
        """Delete a session only if its last use time is still the one given."""
        # ``last_used_at`` is the only mutable column and never moves backwards, so
        # it acts as the row's version. In READ COMMITTED a DELETE that waited for
        # a concurrent ``record_use`` re-checks this condition on the new version
        # of the row and skips it.
        await self._execute(
            delete(SessionModel).where(
                SessionModel.token_hash == session.token_hash.value,
                SessionModel.last_used_at == session.last_used_at,
            )
        )

    async def delete_all_of_user(self, user_id: UserId) -> None:
        """Delete every session of a user."""
        await self._execute(
            delete(SessionModel).where(SessionModel.user_id == user_id.value)
        )

    async def _execute(self, statement: Executable) -> None:
        try:
            await self._session.execute(statement)
            await self._session.flush()
        except (OperationalError, TimeoutError) as exc:
            raise DatabaseUnavailableError() from exc


def _session_model_to_domain(model: SessionModel) -> Session:
    """Rehydrate a domain Session from a persisted ORM model.

    Raises:
        CorruptedRecordError: If the stored row violates the current domain rules.
    """
    try:
        return Session(
            token_hash=SessionTokenHash(value=model.token_hash),
            user_id=UserId(value=model.user_id),
            issued_at=model.issued_at,
            last_used_at=model.last_used_at,
        )
    except DomainValidationError as exc:
        # The user id identifies the record. The token hash is left out of the
        # message as a precaution: ADR-011 does not require it to stay secret.
        raise CorruptedRecordError("Session", f"of user {model.user_id}") from exc


def _session_to_model(session: Session) -> SessionModel:
    """Convert a domain Session into a persisted ORM model."""
    return SessionModel(
        token_hash=session.token_hash.value,
        user_id=session.user_id.value,
        issued_at=session.issued_at,
        last_used_at=session.last_used_at,
    )


def _model_to_domain(model: UserModel) -> User:
    """Rehydrate a domain User aggregate from a persisted ORM model.

    Raises:
        CorruptedRecordError: If the stored row violates the current domain rules,
            or its KDF configuration is not an object with the required keys.
    """
    # Typed as object because the column is typed as an object of the required
    # keys, which is exactly what a corrupted row may not be.
    stored_kdf_configuration: object = model.kdf_configuration
    if (
        not isinstance(stored_kdf_configuration, dict)
        or not stored_kdf_configuration.keys() >= _KDF_CONFIGURATION_KEYS
    ):
        raise CorruptedRecordError("User", str(model.id))
    try:
        return User(
            id=UserId(value=model.id),
            version=AggregateVersion(value=model.version),
            username_index=UsernameIndex(value=model.username_index),
            salt=MasterPasswordSalt(value=base64.b64encode(model.salt).decode()),
            authentication_verifier=AuthenticationVerifier(
                value=model.authentication_verifier,
            ),
            kdf_configuration=_deserialize_kdf(stored_kdf_configuration),
        )
    except DomainValidationError as exc:
        raise CorruptedRecordError("User", str(model.id)) from exc


def _domain_to_model(user: User) -> UserModel:
    """Convert a domain User aggregate into a persisted ORM model."""
    return UserModel(
        id=user.id.value,
        username_index=user.username_index.value,
        salt=base64.b64decode(user.salt.value),
        authentication_verifier=user.authentication_verifier.value,
        kdf_configuration=_serialize_kdf(user.kdf_configuration),
        version=user.version.value,
    )


def _serialize_kdf(config: KdfConfiguration) -> dict[str, int | str]:
    """Convert a KdfConfiguration into a JSON-compatible dictionary."""
    return {
        "algorithm": config.algorithm,
        "memory_kb": config.memory_kb,
        "iterations": config.iterations,
        "parallelism": config.parallelism,
    }


def _deserialize_kdf(config: dict[str, int | str]) -> KdfConfiguration:
    """Convert a JSON-compatible dictionary into a KdfConfiguration."""
    # The casts are for the type checker only: the stored values must reach the
    # domain unconverted, so that KdfConfiguration rejects a corrupted record.
    return KdfConfiguration(
        algorithm=cast(str, config["algorithm"]),
        memory_kb=cast(int, config["memory_kb"]),
        iterations=cast(int, config["iterations"]),
        parallelism=cast(int, config["parallelism"]),
    )


def _is_username_index_violation(error: IntegrityError) -> bool:
    """Return True when the error violates the uniqueness of the username index.

    Any other integrity error, such as a duplicate primary key, is a different
    fault and must not be reported as a taken username.
    """
    if error.orig is None:
        return False

    # Both attributes rely on asyncpg, the only driver the project uses:
    # SQLAlchemy's adapter exposes the SQLSTATE and chains the original asyncpg
    # exception, which is the one that names the violated constraint.
    if getattr(error.orig, "sqlstate", None) != _UNIQUE_VIOLATION_CODE:
        return False

    driver_error = error.orig.__cause__
    constraint_name = getattr(driver_error, "constraint_name", None)
    return constraint_name == USERNAME_INDEX_CONSTRAINT
