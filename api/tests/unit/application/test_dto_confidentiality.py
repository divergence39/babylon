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

REGISTER_COMMAND = RegisterUserCommandDTO(
    username_hash=USERNAME_HASH,
    authentication_key=AUTHENTICATION_KEY,
    salt=SALT,
    kdf_memory_kb=65536,
    kdf_iterations=3,
    kdf_parallelism=4,
)
LOGIN_OPTIONS_QUERY = GetLoginOptionsQueryDTO(username_hash=USERNAME_HASH)
LOGIN_COMMAND = AuthenticateUserCommandDTO(
    username_hash=USERNAME_HASH, authentication_key=AUTHENTICATION_KEY
)
LOGIN_RESPONSE = AuthenticateUserResponseDTO(session_token=SESSION_TOKEN)
SESSION_QUERY = AuthenticateSessionQueryDTO(session_token=SESSION_TOKEN)
AUTHENTICATED_SESSION = AuthenticatedSessionDTO(
    user_id=uuid.uuid7(), session_token_hash=SESSION_TOKEN_HASH
)
ROTATE_COMMAND = RotateCredentialsCommandDTO(
    current_authentication_key=AUTHENTICATION_KEY,
    new_salt=SALT,
    new_authentication_key=OTHER_AUTHENTICATION_KEY,
    new_kdf_memory_kb=65536,
    new_kdf_iterations=3,
    new_kdf_parallelism=4,
)


class TestDtoConfidentiality:
    """A DTO may end up in a log or in a traceback through its representation.

    Authentication keys and session tokens authenticate whoever holds them, and
    the username hash allows a dictionary check. The hash of a session token is
    kept out of the representation too, as a precaution.
    """

    @pytest.mark.parametrize(
        ("dto", "confidential_value"),
        [
            pytest.param(
                REGISTER_COMMAND, USERNAME_HASH, id="register-command-username-hash"
            ),
            pytest.param(
                REGISTER_COMMAND, AUTHENTICATION_KEY, id="register-command-key"
            ),
            pytest.param(
                LOGIN_OPTIONS_QUERY,
                USERNAME_HASH,
                id="login-options-query-username-hash",
            ),
            pytest.param(
                LOGIN_COMMAND, USERNAME_HASH, id="login-command-username-hash"
            ),
            pytest.param(LOGIN_COMMAND, AUTHENTICATION_KEY, id="login-command-key"),
            pytest.param(
                LOGIN_RESPONSE, SESSION_TOKEN, id="login-response-session-token"
            ),
            pytest.param(
                SESSION_QUERY, SESSION_TOKEN, id="session-query-session-token"
            ),
            pytest.param(
                AUTHENTICATED_SESSION,
                SESSION_TOKEN_HASH,
                id="authenticated-session-token-hash",
            ),
            pytest.param(
                ROTATE_COMMAND, AUTHENTICATION_KEY, id="rotate-command-current-key"
            ),
            pytest.param(
                ROTATE_COMMAND, OTHER_AUTHENTICATION_KEY, id="rotate-command-new-key"
            ),
        ],
    )
    def test_the_representation_of_a_dto_does_not_show_a_confidential_value(
        self, dto: object, confidential_value: str
    ) -> None:
        assert confidential_value not in repr(dto)
