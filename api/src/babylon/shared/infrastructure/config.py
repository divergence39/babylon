"""Base configuration for the Babylon application."""

from pydantic import Field, PostgresDsn, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Base configuration for the Babylon application."""

    database_url: PostgresDsn = PostgresDsn(
        "postgresql+asyncpg://user:password@localhost/dbname"
    )

    fallback_salt_key: SecretStr = Field(min_length=32)

    # Without hide_input_in_errors, a rejected secret is echoed in the
    # ValidationError message and ends up in the container logs.
    model_config = SettingsConfigDict(
        env_file=".env", extra="ignore", hide_input_in_errors=True
    )
