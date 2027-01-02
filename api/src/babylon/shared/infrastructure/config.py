"""Base configuration for the Babylon application."""

import itertools
import secrets
from typing import Final, Self

from pydantic import (
    Field,
    IPvAnyNetwork,
    PostgresDsn,
    Secret,
    SecretStr,
    model_validator,
)
from pydantic_settings import BaseSettings, SettingsConfigDict

# Every server secret, by field name. Each must be generated independently, or
# leaking one would also weaken what another protects; the API rejects the most
# common mistake, a reused value (cryptographic specification §6).
_INDEPENDENT_SECRETS: Final = ("fallback_salt_key", "auth_pepper", "username_pepper")


class Settings(BaseSettings):
    """Base configuration for the Babylon application."""

    database_url: Secret[PostgresDsn]

    # Granian silently trusts nobody when this value is malformed.
    trusted_proxy_network: IPvAnyNetwork

    fallback_salt_key: SecretStr = Field(min_length=32)

    auth_pepper: SecretStr = Field(min_length=32)

    username_pepper: SecretStr = Field(min_length=32)

    # Without hide_input_in_errors, a rejected secret is echoed in the
    # ValidationError message and ends up in the container logs.
    model_config = SettingsConfigDict(
        env_file=".env", extra="ignore", hide_input_in_errors=True
    )

    @model_validator(mode="after")
    def _require_independent_secrets(self) -> Self:
        for first, second in itertools.combinations(_INDEPENDENT_SECRETS, 2):
            if secrets.compare_digest(
                getattr(self, first).get_secret_value().encode(),
                getattr(self, second).get_secret_value().encode(),
            ):
                # Names only: the message ends up in the startup logs.
                message = f"{second.upper()} must differ from {first.upper()}."
                raise ValueError(message)
        return self
