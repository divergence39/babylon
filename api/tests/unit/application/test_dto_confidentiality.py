import base64

from babylon.auth.application.authenticate import (
    AuthenticateUserCommandDTO,
    AuthenticateUserResponseDTO,
)
from babylon.auth.application.authenticate_session import (
    AuthenticateSessionQueryDTO,
)
from babylon.auth.application.get_login_options import GetLoginOptionsQueryDTO
from babylon.auth.application.register import RegisterUserCommandDTO

USERNAME_HASH = "MpY6dddb+ipakoYR7mxT69OdERLt+aocCgrztICn9X8="
AUTHENTICATION_KEY = base64.b64encode(bytes(range(32))).decode()
SESSION_TOKEN = base64.b64encode(bytes(range(32, 64))).decode()


class TestInputDtosConfidentiality:
    """The lookup value allows a dictionary check: no input DTO may log it."""

    def test_authenticate_command_repr_does_not_reveal_the_lookup_value(self) -> None:
        command = AuthenticateUserCommandDTO(
            username_hash=USERNAME_HASH, authentication_key=AUTHENTICATION_KEY
        )

        assert USERNAME_HASH not in repr(command)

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
