import pytest
from fastapi import FastAPI
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from babylon.shared.infrastructure.config import Settings
from babylon.shared.presentation.lifespan import lifespan

FALLBACK_SALT_KEY = "k" * 32


async def test_database_errors_do_not_expose_bound_parameters(
    test_database_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SQLAlchemy appends bound parameters to errors, and they may be secrets."""
    monkeypatch.setenv("DATABASE_URL", test_database_url)
    monkeypatch.setenv("FALLBACK_SALT_KEY", FALLBACK_SALT_KEY)
    sensitive_value = "leaky-credential-hash"
    app = FastAPI()

    async with lifespan(app), app.state.session_factory() as session:
        with pytest.raises(DBAPIError) as error_info:
            await session.execute(
                # The server error does not echo the value, isolating SQLAlchemy.
                text("SELECT CAST(:value AS text), 1 / 0"),
                {"value": sensitive_value},
            )

    assert sensitive_value not in str(error_info.value)


async def test_lifespan_exposes_settings_to_request_dependencies(
    test_database_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DATABASE_URL", test_database_url)
    monkeypatch.setenv("FALLBACK_SALT_KEY", FALLBACK_SALT_KEY)
    app = FastAPI()

    async with lifespan(app):
        settings: Settings = app.state.settings

    assert settings.fallback_salt_key.get_secret_value() == FALLBACK_SALT_KEY
