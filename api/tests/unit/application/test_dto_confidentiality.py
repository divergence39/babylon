import base64
import uuid

import pytest

from babylon.auth.application.authenticate import (
    AuthenticateUserCommandDTO,
    AuthenticateUserResponseDTO,
)
from babylon.auth.application.authenticate_session import (
    AuthenticatedSessionDTO,
    AuthenticateSessionQueryDTO,
)
from babylon.auth.application.get_login_options import GetLoginOptionsQueryDTO
from babylon.auth.application.register import RegisterUserCommandDTO
from babylon.auth.application.rotate_credentials import RotateCredentialsCommandDTO

from .conftest import AUTHENTICATION_KEY, OTHER_AUTHENTICATION_KEY, USERNAME_HASH

SALT = base64.b64encode(b"C" * 32).decode()
SESSION_TOKEN = base64.b64encode(b"T" * 32).decode()
SESSION_TOKEN_HASH = base64.b64encode(b"H" * 32).decode()


class TestDtoConfidentiality:
    """A DTO may end up in a log or in a traceback through its representation.

    Authentication keys and session tokens authenticate whoever holds them, and
    the username hash allows a dictionary check. The hash of a session token is
    left out as a precaution.
    """

    @pytest.mark.parametrize(
        ("dto", "confidential_values"),
        [
            pytest.param(
                RegisterUserCommandDTO(
                    username_hash=USERNAME_HASH,
                    authentication_key=AUTHENTICATION_KEY,
                    salt=SALT,
                    kdf_memory_kb=65536,
                    kdf_iterations=3,
                    kdf_parallelism=4,
                ),
                [USERNAME_HASH, AUTHENTICATION_KEY],
                id="register-command",
            ),
            pytest.param(
                GetLoginOptionsQueryDTO(username_hash=USERNAME_HASH),
                [USERNAME_HASH],
                id="login-options-query",
            ),
            pytest.param(
                AuthenticateUserCommandDTO(
                    username_hash=USERNAME_HASH, authentication_key=AUTHENTICATION_KEY
                ),
                [USERNAME_HASH, AUTHENTICATION_KEY],
                id="login-command",
            ),
            pytest.param(
                AuthenticateUserResponseDTO(session_token=SESSION_TOKEN),
                [SESSION_TOKEN],
                id="login-response",
            ),
            pytest.param(
                AuthenticateSessionQueryDTO(session_token=SESSION_TOKEN),
                [SESSION_TOKEN],
                id="session-query",
            ),
            pytest.param(
                AuthenticatedSessionDTO(
                    user_id=uuid.uuid7(), session_token_hash=SESSION_TOKEN_HASH
                ),
                [SESSION_TOKEN_HASH],
                id="authenticated-session",
            ),
            pytest.param(
                RotateCredentialsCommandDTO(
                    current_authentication_key=AUTHENTICATION_KEY,
                    new_salt=SALT,
                    new_authentication_key=OTHER_AUTHENTICATION_KEY,
                    new_kdf_memory_kb=65536,
                    new_kdf_iterations=3,
                    new_kdf_parallelism=4,
                ),
                [AUTHENTICATION_KEY, OTHER_AUTHENTICATION_KEY],
                id="rotate-command",
            ),
        ],
    )
    def test_the_representation_of_a_dto_shows_no_confidential_value(
        self, dto: object, confidential_values: list[str]
    ) -> None:
        shown = [value for value in confidential_values if value in repr(dto)]

        assert shown == []
