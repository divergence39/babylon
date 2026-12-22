import pytest
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncEngine, async_sessionmaker
from starlette.datastructures import State

from babylon.main import app
from babylon.shared.presentation.lifespan import lifespan
from tests.settings_environment import FALLBACK_SALT_KEY, set_settings_environment


async def test_the_application_starts_with_its_settings_and_session_factory(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The endpoint tests replace the dependencies that read them."""
    set_settings_environment(monkeypatch)
    # The application is shared by the whole process: leave its state as it was.
    monkeypatch.setattr(app, "state", State())

    async with app.router.lifespan_context(app):
        settings = app.state.settings
        session_factory = app.state.session_factory

    assert settings.fallback_salt_key.get_secret_value() == FALLBACK_SALT_KEY
    assert isinstance(session_factory, async_sessionmaker)


async def test_the_lifespan_disposes_the_engine_when_an_exception_escapes_the_context(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A failing shutdown path must not leak the connection pool."""
    set_settings_environment(monkeypatch)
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
