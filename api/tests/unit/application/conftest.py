import base64
import uuid
from collections.abc import Callable

import pytest

from babylon.auth.domain.entities import User
from babylon.auth.domain.value_objects import (
    AggregateVersion,
    AuthenticationKey,
    KdfConfiguration,
    MasterPasswordSalt,
    UserId,
    UsernameHash,
)

from .fakes import (
    FakeAuthenticationVerifierDeriver,
    FakeUnitOfWork,
    StubFallbackSaltGenerator,
)

AUTHENTICATION_KEY = base64.b64encode(b"K" * 32).decode()
OTHER_AUTHENTICATION_KEY = base64.b64encode(b"O" * 32).decode()


@pytest.fixture
def authentication_key() -> str:
    """The key the users built by ``user_factory`` authenticate with."""
    return AUTHENTICATION_KEY


@pytest.fixture
def other_authentication_key() -> str:
    """A well-formed key that belongs to no user built by ``user_factory``."""
    return OTHER_AUTHENTICATION_KEY


@pytest.fixture
def uow() -> FakeUnitOfWork:
    return FakeUnitOfWork()


@pytest.fixture
def salt_generator() -> StubFallbackSaltGenerator:
    return StubFallbackSaltGenerator()


@pytest.fixture
def verifier_deriver() -> FakeAuthenticationVerifierDeriver:
    return FakeAuthenticationVerifierDeriver()


@pytest.fixture
def user_factory(
    authentication_key: str,
) -> Callable[[str, str, int], User]:
    # A separate deriver, so the one injected in the use case only records the
    # calls made by the use case itself.
    verifier = FakeAuthenticationVerifierDeriver().derive_verifier(
        AuthenticationKey(authentication_key)
    )

    def _create_user(
        username_hash: str, salt: str = "B" * 32, kdf_mem: int = 65536
    ) -> User:
        return User(
            id=UserId(uuid.uuid7()),
            version=AggregateVersion(1),
            username_hash=UsernameHash(username_hash),
            salt=MasterPasswordSalt(salt),
            authentication_verifier=verifier,
            kdf_configuration=KdfConfiguration("argon2id", kdf_mem, 3, 4),
        )

    return _create_user
