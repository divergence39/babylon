import base64
import uuid

from babylon.auth.application.authenticate import (
    AuthenticateUserQueryDTO,
    AuthenticateUserResponseDTO,
)
from babylon.auth.application.authenticate_session import (
    AuthenticatedSessionDTO,
    AuthenticateSessionQueryDTO,
)
from babylon.auth.application.get_login_options import GetLoginOptionsQueryDTO
from babylon.auth.application.register import RegisterUserCommandDTO
from babylon.auth.application.revoke_session import RevokeSessionCommandDTO

USERNAME_HASH = "MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8="
AUTHENTICATION_KEY = base64.b64encode(bytes(range(32))).decode()
SESSION_TOKEN = base64.b64encode(bytes(range(32, 64))).decode()
SESSION_TOKEN_HASH = base64.b64encode(bytes(range(64, 96))).decode()


class TestInputDtosConfidentiality:
    """The lookup value allows a dictionary check: no input DTO may log it."""

    def test_authenticate_query_repr_does_not_reveal_the_lookup_value(self) -> None:
        query = AuthenticateUserQueryDTO(
            username_hash=USERNAME_HASH, authentication_key=AUTHENTICATION_KEY
        )

        assert USERNAME_HASH not in repr(query)

    def test_login_options_query_repr_does_not_reveal_the_lookup_value(self) -> None:
        query = GetLoginOptionsQueryDTO(username_hash=USERNAME_HASH)

        assert USERNAME_HASH not in repr(query)

    def test_register_command_repr_does_not_reveal_the_lookup_value(self) -> None:
        command = RegisterUserCommandDTO(
            username_hash=USERNAME_HASH,
            authentication_key=AUTHENTICATION_KEY,
            salt="Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2M=",
            kdf_memory_kb=65536,
            kdf_iterations=3,
            kdf_parallelism=4,
        )

        assert USERNAME_HASH not in repr(command)


class TestOutputDtosConfidentiality:
    """The session token is a bearer credential: no output DTO may log it."""

    def test_authenticate_response_repr_does_not_reveal_the_session_token(
        self,
    ) -> None:
        response = AuthenticateUserResponseDTO(session_token=SESSION_TOKEN)

        assert SESSION_TOKEN not in repr(response)

    def test_session_query_repr_does_not_reveal_the_session_token(self) -> None:
        query = AuthenticateSessionQueryDTO(session_token=SESSION_TOKEN)

        assert SESSION_TOKEN not in repr(query)


class TestSessionDtosConfidentiality:
    """The token hash identifies a session: no DTO that carries it may log it."""

    def test_authenticated_session_repr_does_not_reveal_the_token_hash(self) -> None:
        authenticated = AuthenticatedSessionDTO(
            user_id=uuid.uuid7(), session_token_hash=SESSION_TOKEN_HASH
        )

        assert SESSION_TOKEN_HASH not in repr(authenticated)

    def test_revoke_command_repr_does_not_reveal_the_token_hash(self) -> None:
        command = RevokeSessionCommandDTO(session_token_hash=SESSION_TOKEN_HASH)

        assert SESSION_TOKEN_HASH not in repr(command)
