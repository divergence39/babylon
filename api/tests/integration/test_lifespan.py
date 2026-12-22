import pytest
from fastapi import FastAPI
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from babylon.shared.presentation.lifespan import lifespan
from tests.settings_environment import set_settings_environment


async def test_database_errors_do_not_expose_bound_parameters(
    test_database_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """SQLAlchemy appends bound parameters to errors, and they may be secrets."""
    set_settings_environment(monkeypatch, database_url=test_database_url)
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
