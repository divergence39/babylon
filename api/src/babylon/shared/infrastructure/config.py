"""Base configuration for the Babylon application."""

import secrets
from typing import Self

from pydantic import Field, PostgresDsn, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Base configuration for the Babylon application."""

    database_url: PostgresDsn

    fallback_salt_key: SecretStr = Field(min_length=32)

    auth_pepper: SecretStr = Field(min_length=32)

    # Without hide_input_in_errors, a rejected secret is echoed in the
    # ValidationError message and ends up in the container logs.
    model_config = SettingsConfigDict(
        env_file=".env", extra="ignore", hide_input_in_errors=True
    )

    @model_validator(mode="after")
    def _reject_reused_auth_pepper(self) -> Self:
        # ADR-010: the pepper must be independent of every other server secret,
        # or leaking that secret would also expose the verifiers to offline
        # guessing.
        if secrets.compare_digest(
            self.auth_pepper.get_secret_value().encode(),
            self.fallback_salt_key.get_secret_value().encode(),
        ):
            message = "AUTH_PEPPER must differ from FALLBACK_SALT_KEY."
            raise ValueError(message)
        return self
