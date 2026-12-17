"""Fake implementations for Application Layer unit tests."""

import base64
import copy
import hashlib
import types
from uuid import UUID

from babylon.auth.application.ports import (
    IAuthenticationVerifierDeriver,
    IFallbackSaltGenerator,
    IUsernameIndexer,
)
from babylon.auth.domain.entities import User
from babylon.auth.domain.exceptions import (
    UserAlreadyExistsError,
    UserConcurrencyError,
)
from babylon.auth.domain.ports.unit_of_work import IUnitOfWork
from babylon.auth.domain.ports.user_repository import IUserRepository
from babylon.auth.domain.value_objects import (
    AuthenticationKey,
    AuthenticationVerifier,
    MasterPasswordSalt,
    UserId,
    UsernameHash,
    UsernameIndex,
)


class FakeUserRepository(IUserRepository):
    def __init__(self) -> None:
        self._users: dict[UUID, User] = {}

    async def add(self, user: User) -> None:
        if user.id.value in self._users:
            raise UserAlreadyExistsError()
        for existing_id, existing_user in self._users.items():
            if (
                existing_user.username_index == user.username_index
                and existing_id != user.id.value
            ):
                raise UserAlreadyExistsError()
        self._users[user.id.value] = copy.deepcopy(user)

    async def update(self, user: User) -> None:
        for existing_id, existing_user in self._users.items():
            if (
                existing_user.username_index == user.username_index
                and existing_id != user.id.value
            ):
                raise UserAlreadyExistsError()
        existing_user = self._users[user.id.value]
        if existing_user.version != user.original_version:
            raise UserConcurrencyError(str(user.id.value))
        self._users[user.id.value] = copy.deepcopy(user)

    async def find_by_id(self, id: UserId) -> User | None:
        return copy.deepcopy(self._users.get(id.value))

    async def find_by_username_index(
        self, username_index: UsernameIndex
    ) -> User | None:
        for u in self._users.values():
            if u.username_index == username_index:
                return copy.deepcopy(u)
        return None


class FakeUnitOfWork(IUnitOfWork):
    def __init__(self) -> None:
        self._users = FakeUserRepository()
        self.committed = False
        self.rolled_back = False

    @property
    def users(self) -> FakeUserRepository:
        return self._users

    async def __aenter__(self) -> FakeUnitOfWork:
        self.committed = False
        self.rolled_back = False
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: types.TracebackType | None,
    ) -> None:
        if exc_type is not None or not self.committed:
            await self.rollback()

    async def commit(self) -> None:
        self.committed = True

    async def rollback(self) -> None:
        self.rolled_back = True


class StubFallbackSaltGenerator(IFallbackSaltGenerator):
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
