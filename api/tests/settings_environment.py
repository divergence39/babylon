"""Environment variables that make the application settings valid."""

import pytest

DATABASE_CREDENTIAL = "db-credential"
DATABASE_URL = f"postgresql+asyncpg://user:{DATABASE_CREDENTIAL}@localhost/dbname"
# All different: the settings reject a reused secret, and wiring the wrong one
# must change the output.
FALLBACK_SALT_KEY = "fallback-salt-key-" + "k" * 30
AUTH_PEPPER = "auth-pepper-" + "p" * 30
USERNAME_PEPPER = "username-pepper-" + "u" * 30
# Not the network of Compose: a value written in the code must not pass for it.
TRUSTED_PROXY_NETWORK = "10.20.30.0/24"


def set_settings_environment(
    monkeypatch: pytest.MonkeyPatch, database_url: str = DATABASE_URL
) -> None:
    """Set every required variable, whatever the developer's environment holds."""
    monkeypatch.setenv("DATABASE_URL", database_url)
    monkeypatch.setenv("FALLBACK_SALT_KEY", FALLBACK_SALT_KEY)
    monkeypatch.setenv("AUTH_PEPPER", AUTH_PEPPER)
    monkeypatch.setenv("USERNAME_PEPPER", USERNAME_PEPPER)
    monkeypatch.setenv("TRUSTED_PROXY_NETWORK", TRUSTED_PROXY_NETWORK)
