"""Base configuration for the Babylon application."""

from pydantic import PostgresDsn
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Base configuration for the Babylon application."""

    database_url: PostgresDsn = PostgresDsn(
        "postgresql+asyncpg://user:password@localhost/dbname"
    )

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")
