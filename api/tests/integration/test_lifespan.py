import pytest
from fastapi import FastAPI
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine

from babylon.shared.infrastructure.config import Settings
from babylon.shared.presentation.lifespan import lifespan

FALLBACK_SALT_KEY = "k" * 32
AUTH_PEPPER = "p" * 32
USERNAME_PEPPER = "u" * 32


async def test_database_errors_do_not_expose_bound_parameters(
    test_database_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SQLAlchemy appends bound parameters to errors, and they may be secrets."""
    monkeypatch.setenv("DATABASE_URL", test_database_url)
    monkeypatch.setenv("FALLBACK_SALT_KEY", FALLBACK_SALT_KEY)
    monkeypatch.setenv("AUTH_PEPPER", AUTH_PEPPER)
    monkeypatch.setenv("USERNAME_PEPPER", USERNAME_PEPPER)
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
    monkeypatch.setenv("AUTH_PEPPER", AUTH_PEPPER)
    monkeypatch.setenv("USERNAME_PEPPER", USERNAME_PEPPER)
    app = FastAPI()

    async with lifespan(app):
        settings: Settings = app.state.settings

    assert settings.fallback_salt_key.get_secret_value() == FALLBACK_SALT_KEY


async def test_lifespan_disposes_engine_when_an_exception_escapes_the_context(
    test_database_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failing shutdown path must not leak the connection pool."""
    monkeypatch.setenv("DATABASE_URL", test_database_url)
    monkeypatch.setenv("FALLBACK_SALT_KEY", FALLBACK_SALT_KEY)
    monkeypatch.setenv("AUTH_PEPPER", AUTH_PEPPER)
    monkeypatch.setenv("USERNAME_PEPPER", USERNAME_PEPPER)
    original_dispose = AsyncEngine.dispose
    dispose_call_count = 0

    async def counting_dispose(engine: AsyncEngine, close: bool = True) -> None:
        nonlocal dispose_call_count
        dispose_call_count += 1
        await original_dispose(engine, close=close)

    monkeypatch.setattr(AsyncEngine, "dispose", counting_dispose)

    async def run_failing_lifespan() -> None:
        async with lifespan(FastAPI()):
            message = "shutdown failure"
            raise RuntimeError(message)

    with pytest.raises(RuntimeError, match="shutdown failure"):
        await run_failing_lifespan()

    assert dispose_call_count == 1
