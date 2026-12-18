"""SQLAlchemy repository implementation for the User aggregate."""

from __future__ import annotations

import base64
from datetime import datetime

from sqlalchemy import Select, delete, or_, select, update
from sqlalchemy.exc import IntegrityError, OperationalError, TimeoutError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql import Executable

from babylon.auth.domain.entities import (
    SESSION_ABSOLUTE_LIFETIME,
    SESSION_IDLE_TIMEOUT,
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

    async def find_by_username_index(
        self, username_index: UsernameIndex
    ) -> User | None:
        """Find a single user by the keyed blind index of their username."""
        statement = select(UserModel).where(
            UserModel.username_index == username_index.value
        )
        return await self._find_one(statement)

    async def find_by_username_index_for_login(
        self, username_index: UsernameIndex
    ) -> User | None:
        """Find a user by username index, share-locking their row."""
        # FOR SHARE conflicts with the FOR NO KEY UPDATE that a credential
        # rotation takes, whichever of the two comes first, and is held until the
        # transaction ends. The foreign key check of the session insert would take
        # only FOR KEY SHARE, which does not conflict with it. Each unit of work
        # has its own session, so no stale object of the identity map can be
        # returned in place of the locked row.
        statement = (
            select(UserModel)
            .where(UserModel.username_index == username_index.value)
            .with_for_update(read=True)
        )
        return await self._find_one(statement)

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

    async def delete_all_of_user(self, user_id: UserId) -> None:
        """Delete every session of a user."""
        await self._execute(
            delete(SessionModel).where(SessionModel.user_id == user_id.value)
        )

    async def delete_expired(self, now: datetime) -> None:
        """Delete every session that is expired at the given time."""
        # Same limits and inclusive boundaries as Session.is_expired.
        await self._execute(
            delete(SessionModel).where(
                or_(
                    SessionModel.last_used_at <= now - SESSION_IDLE_TIMEOUT,
                    SessionModel.issued_at <= now - SESSION_ABSOLUTE_LIFETIME,
                )
            )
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
        # The user id identifies the record: the token hash is a credential
        # identifier and must not reach logs through the error message.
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
        CorruptedRecordError: If the stored row violates the current domain rules.
    """
    try:
        return User(
            id=UserId(value=model.id),
            version=AggregateVersion(value=model.version),
            username_index=UsernameIndex(value=model.username_index),
            salt=MasterPasswordSalt(value=base64.b64encode(model.salt).decode()),
            authentication_verifier=AuthenticationVerifier(
                value=model.authentication_verifier,
            ),
            kdf_configuration=_deserialize_kdf(model.kdf_configuration),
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
    return KdfConfiguration(
        algorithm=str(config["algorithm"]),
        memory_kb=int(config["memory_kb"]),
        iterations=int(config["iterations"]),
        parallelism=int(config["parallelism"]),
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
