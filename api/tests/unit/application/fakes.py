"""Fake implementations for Application Layer unit tests."""

import base64
import hashlib
import types
from uuid import UUID

from babylon.auth.application.ports import (
    IAuthenticationVerifierDeriver,
    IFallbackSaltGenerator,
    ISessionTokenService,
    IUsernameIndexer,
)
from babylon.auth.domain.entities import Session, User
from babylon.auth.domain.exceptions import (
    UserAlreadyExistsError,
    UserConcurrencyError,
)
from babylon.auth.domain.ports.session_repository import ISessionRepository
from babylon.auth.domain.ports.unit_of_work import IUnitOfWork
from babylon.auth.domain.ports.user_repository import IUserRepository
from babylon.auth.domain.value_objects import (
    AuthenticationKey,
    AuthenticationVerifier,
    MasterPasswordSalt,
    SessionToken,
    SessionTokenHash,
    UserId,
    UsernameHash,
    UsernameIndex,
)


class DuplicateKeyError(Exception):
    """Stands in for the integrity error of the database.

    No port declares it, so a use case must not handle it.
    """


def _copy_user(user: User) -> User:
    """Rebuild a user from its state, as the SQLAlchemy adapter does from a row.

    The rebuilt user is detached from the original and treats its version as the
    one it was loaded with, so a user read after a save can be saved again.
    """
    return User(
        id=user.id,
        version=user.version,
        username_index=user.username_index,
        salt=user.salt,
        authentication_verifier=user.authentication_verifier,
        kdf_configuration=user.kdf_configuration,
    )


class FakeUserRepository(IUserRepository):
    def __init__(self) -> None:
        self._users: dict[UUID, User] = {}
        self._committed: dict[UUID, User] = {}

    async def add(self, user: User) -> None:
        if user.id.value in self._users:
            raise DuplicateKeyError()
        for existing_user in self._users.values():
            if existing_user.username_index == user.username_index:
                raise UserAlreadyExistsError()
        self._users[user.id.value] = _copy_user(user)

    async def update(self, user: User) -> None:
        stored = self._users.get(user.id.value)
        if stored is None or stored.version != user.original_version:
            raise UserConcurrencyError(str(user.id.value))
        for existing_id, existing_user in self._users.items():
            if (
                existing_user.username_index == user.username_index
                and existing_id != user.id.value
            ):
                raise UserAlreadyExistsError()
        self._users[user.id.value] = _copy_user(user)

    async def find_by_id(self, id: UserId) -> User | None:
        user = self._users.get(id.value)
        return None if user is None else _copy_user(user)

    async def find_by_username_index(
        self, username_index: UsernameIndex
    ) -> User | None:
        for user in self._users.values():
            if user.username_index == username_index:
                return _copy_user(user)
        return None

    async def find_by_username_index_for_update(
        self, username_index: UsernameIndex
    ) -> User | None:
        # A fake has no concurrent transactions, hence nothing to reserve.
        return await self.find_by_username_index(username_index)

    async def find_by_id_for_update(self, id: UserId) -> User | None:
        # A fake has no concurrent transactions, hence nothing to reserve.
        return await self.find_by_id(id)

    def commit(self) -> None:
        self._committed = dict(self._users)

    def rollback(self) -> None:
        self._users = dict(self._committed)


def _copy_session(session: Session) -> Session:
    """Rebuild a session from its state, detached from the original."""
    return Session(
        token_hash=session.token_hash,
        user_id=session.user_id,
        issued_at=session.issued_at,
        last_used_at=session.last_used_at,
    )


class FakeSessionRepository(ISessionRepository):
    """Unlike the database, it accepts a session of a user that is not stored."""

    def __init__(self) -> None:
        self._sessions: dict[SessionTokenHash, Session] = {}
        self._committed: dict[SessionTokenHash, Session] = {}

    async def add(self, session: Session) -> None:
        if session.token_hash in self._sessions:
            raise DuplicateKeyError()
        self._sessions[session.token_hash] = _copy_session(session)

    async def find_by_token_hash(self, token_hash: SessionTokenHash) -> Session | None:
        session = self._sessions.get(token_hash)
        return None if session is None else _copy_session(session)

    async def find_all_of_user(self, user_id: UserId) -> list[Session]:
        return [
            _copy_session(session)
            for session in self._sessions.values()
            if session.user_id == user_id
        ]

    async def record_use(self, session: Session) -> None:
        stored = self._sessions.get(session.token_hash)
        if stored is not None and session.last_used_at > stored.last_used_at:
            self._sessions[session.token_hash] = _copy_session(session)

    async def delete(self, token_hash: SessionTokenHash) -> None:
        self._sessions.pop(token_hash, None)

    async def delete_if_unchanged(self, session: Session) -> None:
        stored = self._sessions.get(session.token_hash)
        if stored is not None and stored.last_used_at == session.last_used_at:
            del self._sessions[session.token_hash]

    async def delete_all_of_user(self, user_id: UserId) -> None:
        self._sessions = {
            token_hash: session
            for token_hash, session in self._sessions.items()
            if session.user_id != user_id
        }

    def commit(self) -> None:
        self._committed = dict(self._sessions)

    def rollback(self) -> None:
        self._sessions = dict(self._committed)


class FakeUnitOfWork(IUnitOfWork):
    """Discards the writes that are not committed, as a database does.

    Unlike the real one, it gives access to the repositories outside its context,
    so that tests can store data and read the outcome. What they store must be
    committed too.
    """

    def __init__(self) -> None:
        self._users = FakeUserRepository()
        self._sessions = FakeSessionRepository()
        self._active = False
        self.committed = False

    @property
    def users(self) -> FakeUserRepository:
        return self._users

    @property
    def sessions(self) -> FakeSessionRepository:
        return self._sessions

    async def __aenter__(self) -> FakeUnitOfWork:
        self._active = True
        self.committed = False
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: types.TracebackType | None,
    ) -> None:
        # Even after a commit: closing the real session discards later writes.
        await self.rollback()
        self._active = False

    async def commit(self) -> None:
        self._users.commit()
        self._sessions.commit()
        # A commit outside the context is a test storing its data, not the use case.
        self.committed = self._active

    async def rollback(self) -> None:
        self._users.rollback()
        self._sessions.rollback()


class FakeFallbackSaltGenerator(IFallbackSaltGenerator):
    """Returns a fixed valid salt and records the username hashes it was asked for."""

    SALT = MasterPasswordSalt(base64.b64encode(b"S" * 32).decode())

    def __init__(self) -> None:
        self.calls: list[UsernameHash] = []

    def generate_fallback_salt(self, username_hash: UsernameHash) -> MasterPasswordSalt:
        self.calls.append(username_hash)
        return self.SALT


class FakeAuthenticationVerifierDeriver(IAuthenticationVerifierDeriver):
    """Derives a deterministic verifier that differs from the key.

    Records every key it was asked for, so tests can check that the work is
    done even when the user does not exist.
    """

    def __init__(self) -> None:
        self.calls: list[AuthenticationKey] = []

    def derive_verifier(
        self, authentication_key: AuthenticationKey
    ) -> AuthenticationVerifier:
        self.calls.append(authentication_key)
        digest = hashlib.sha256(b"fake-pepper" + authentication_key.value.encode())
        return AuthenticationVerifier(base64.b64encode(digest.digest()).decode())


class FakeUsernameIndexer(IUsernameIndexer):
    """Derives a deterministic index that differs from the lookup value.

    Records the lookup values it was asked for.
    """

    def __init__(self) -> None:
        self.calls: list[UsernameHash] = []

    def compute_index(self, username_hash: UsernameHash) -> UsernameIndex:
        self.calls.append(username_hash)
        digest = hashlib.sha256(username_hash.value.encode()).digest()
        return UsernameIndex(base64.b64encode(digest).decode())


class FakeSessionTokenService(ISessionTokenService):
    """Issues deterministic, distinct tokens and hashes that differ from them.

    Records the tokens it issued, so tests can tell which token a session was
    opened with.
    """

    def __init__(self) -> None:
        self.issued: list[SessionToken] = []

    def generate_token(self) -> SessionToken:
        counter = len(self.issued) + 1
        token = SessionToken(base64.b64encode(counter.to_bytes(32, "big")).decode())
        self.issued.append(token)
        return token

    def hash_token(self, token: SessionToken) -> SessionTokenHash:
        digest = hashlib.sha256(b"fake-session-token" + token.value.encode())
        return SessionTokenHash(base64.b64encode(digest.digest()).decode())
