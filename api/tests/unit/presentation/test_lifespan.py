import pytest
from fastapi import FastAPI
from sqlalchemy.ext.asyncio import AsyncEngine

from babylon.shared.infrastructure.config import Settings
from babylon.shared.presentation.lifespan import lifespan
from tests.settings_environment import FALLBACK_SALT_KEY, set_settings_environment


async def test_lifespan_exposes_settings_to_request_dependencies(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    set_settings_environment(monkeypatch)
    app = FastAPI()

    async with lifespan(app):
        settings: Settings = app.state.settings

    assert settings.fallback_salt_key.get_secret_value() == FALLBACK_SALT_KEY


async def test_lifespan_disposes_engine_when_an_exception_escapes_the_context(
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
