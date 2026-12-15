import asyncio
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import NullPool, text
from sqlalchemy.ext.asyncio import create_async_engine

from .conftest import ALEMBIC_INI_PATH

UNREACHABLE_DATABASE_URL = (
    "postgresql+asyncpg://nobody:nothing@unreachable.invalid/none"
)


def load_alembic_ini() -> Config:
    """Load alembic.ini as the alembic CLI does, without test overrides."""
    return Config(str(ALEMBIC_INI_PATH))


# The database is already at head, so a successful upgrade proves only that the
# expected URL was used: any other URL fails to connect.
def test_migrations_read_the_database_url_from_the_environment(
    monkeypatch: pytest.MonkeyPatch, test_database_url: str
) -> None:
    monkeypatch.setenv("DATABASE_URL", test_database_url)

    command.upgrade(load_alembic_ini(), "head")


@pytest.mark.parametrize("database_url", [None, ""], ids=["unset", "empty"])
def test_migrations_refuse_to_run_without_a_database_url(
    monkeypatch: pytest.MonkeyPatch, database_url: str | None
) -> None:
    if database_url is None:
        monkeypatch.delenv("DATABASE_URL", raising=False)
    else:
        monkeypatch.setenv("DATABASE_URL", database_url)

    with pytest.raises(ValueError, match="DATABASE_URL"):
        command.upgrade(load_alembic_ini(), "head")


def test_an_explicit_database_url_takes_precedence_over_the_environment(
    monkeypatch: pytest.MonkeyPatch, test_database_url: str
) -> None:
    # Keeps a DATABASE_URL exported in the developer's shell from pointing the
    # test migrations at a real database.
    monkeypatch.setenv("DATABASE_URL", UNREACHABLE_DATABASE_URL)
    config = load_alembic_ini()
    config.set_main_option("sqlalchemy.url", test_database_url)

    command.upgrade(config, "head")


def _run_sql(database_url: str, sql: str) -> list[Any]:
    """Run one statement in its own transaction, outside any test fixture."""

    async def _run() -> list[Any]:
        engine = create_async_engine(database_url, poolclass=NullPool)
        try:
            async with engine.begin() as connection:
                result = await connection.execute(text(sql))
                return list(result.all()) if result.returns_rows else []
        finally:
            await engine.dispose()

    return asyncio.run(_run())


def test_verifier_migration_resets_users_and_replaces_the_auth_hash_column(
    alembic_config: Config, test_database_url: str
) -> None:
    """ADR-010: stored PHC strings cannot become verifiers, so users are reset."""
    command.downgrade(alembic_config, "0001_create_users_table")
    try:
        _run_sql(
            test_database_url,
            "INSERT INTO users (id, username, salt, server_auth_hash, "
            "kdf_configuration) VALUES ('018e6c4e-5e13-7fa3-aecd-8c4cc87ed165', "
            "'legacy-user', 'salt', '$argon2id$legacy', '{}')",
        )

        command.upgrade(alembic_config, "0002_authentication_verifier")

        assert _run_sql(test_database_url, "SELECT count(*) FROM users") == [(0,)]
        columns = _run_sql(
            test_database_url,
            "SELECT column_name, character_maximum_length, is_nullable "
            "FROM information_schema.columns WHERE table_name = 'users' "
            "AND column_name IN ('server_auth_hash', 'authentication_verifier')",
        )
        assert columns == [("authentication_verifier", 44, "NO")]
    finally:
        command.upgrade(alembic_config, "head")
