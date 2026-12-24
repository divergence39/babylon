import asyncio
import os
import sys
from collections.abc import Generator
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import NullPool, text
from sqlalchemy.ext.asyncio import AsyncConnection, create_async_engine

from babylon.shared.infrastructure.database.base import Base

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


async def test_the_migrated_database_matches_the_models(test_database_url: str) -> None:
    """A model changed without its migration would only fail once deployed."""
    # In its own process: here the tests have already imported the models, which
    # would hide an env.py that does not load them.
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "alembic",
        "-c",
        str(ALEMBIC_INI_PATH),
        "check",
        env={
            **os.environ,
            "DATABASE_URL": test_database_url,
            "PYTHONPATH": str(ALEMBIC_INI_PATH.parent / "src"),
        },
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
    )
    output, _ = await process.communicate()

    assert process.returncode == 0, output.decode()


# The parts of the current schema, as PostgreSQL itself writes them, that
# `alembic check` leaves out and the models declare today. It also leaves out the
# method and the predicate of an index, but no model sets them. The names of the
# primary keys are not read: only the migrations choose them.
_PRIMARY_KEYS_CHECKS_AND_DEFAULTS = {
    "primary-keys": (
        "SELECT conrelid::regclass::text, pg_get_constraintdef(oid) "
        "FROM pg_constraint "
        "WHERE contype = 'p' AND connamespace = current_schema()::regnamespace "
        # Alembic's own table has no model.
        "AND conrelid::regclass::text <> 'alembic_version'"
    ),
    "check-constraints": (
        "SELECT conrelid::regclass::text, conname, pg_get_constraintdef(oid) "
        "FROM pg_constraint "
        "WHERE contype = 'c' AND connamespace = current_schema()::regnamespace"
    ),
    "column-defaults": (
        "SELECT table_name, column_name, column_default "
        "FROM information_schema.columns "
        "WHERE table_schema = current_schema() AND column_default IS NOT NULL"
    ),
}


@pytest.mark.parametrize(
    "query",
    _PRIMARY_KEYS_CHECKS_AND_DEFAULTS.values(),
    ids=_PRIMARY_KEYS_CHECKS_AND_DEFAULTS.keys(),
)
async def test_the_migrations_and_the_models_agree_on_primary_keys_checks_and_defaults(
    connection: AsyncConnection, query: str
) -> None:
    migrated = set(await connection.execute(text(query)))

    # Rolled back with the connection, so it does not stay in the shared database.
    await connection.execute(text("CREATE SCHEMA modelled"))
    # Alone on the search path: the tables are created there, and PostgreSQL
    # writes their names without a schema, as it does for the migrated ones.
    await connection.execute(text("SET LOCAL search_path TO modelled"))
    await connection.run_sync(Base.metadata.create_all, checkfirst=False)
    modelled = set(await connection.execute(text(query)))

    # Two empty results would match.
    assert modelled
    assert migrated == modelled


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


_USERS_REVISION = "0001_create_users_table"
_VERIFIER_REVISION = "0002_authentication_verifier"
_BLIND_INDEX_REVISION = "0003_username_blind_index"
_SESSIONS_REVISION = "0004_sessions_table"

# A placeholder per column type, so a row can be inserted whatever the schema
# of the revision under test looks like.
_PLACEHOLDER_BY_TYPE = {
    "uuid": "'018e6c4e-5e13-7fa3-aecd-8c4cc87ed165'",
    "character varying": "'legacy'",
    "text": "'legacy'",
    "bytea": "decode('00', 'hex')",
    "jsonb": "'{}'::jsonb",
    "integer": "1",
}


def _insert_placeholder_user(database_url: str) -> None:
    """Insert a user row filling every required column of the current schema."""
    required_columns = _run_sql(
        database_url,
        "SELECT column_name, data_type FROM information_schema.columns "
        "WHERE table_name = 'users' AND is_nullable = 'NO' "
        "AND column_default IS NULL ORDER BY ordinal_position",
    )
    unsupported = [t for _, t in required_columns if t not in _PLACEHOLDER_BY_TYPE]
    assert not unsupported, f"No placeholder for column types {unsupported}"
    names = ", ".join(name for name, _ in required_columns)
    values = ", ".join(_PLACEHOLDER_BY_TYPE[t] for _, t in required_columns)
    _run_sql(database_url, f"INSERT INTO users ({names}) VALUES ({values})")  # noqa: S608


def _revision_before(alembic_config: Config, revision: str) -> str:
    """Derive, not hardcode, the parent: migrations may be renumbered later."""
    previous_revision = (
        ScriptDirectory.from_config(alembic_config).get_revision(revision).down_revision
    )
    assert isinstance(previous_revision, str), "expected a single parent revision"
    return previous_revision


def _count_users(database_url: str) -> int:
    return int(_run_sql(database_url, "SELECT count(*) FROM users")[0][0])


def _user_columns(database_url: str) -> list[Any]:
    """Describe every column of the users table, by name."""
    return _run_sql(
        database_url,
        "SELECT column_name, character_maximum_length, is_nullable "
        "FROM information_schema.columns WHERE table_name = 'users' "
        "ORDER BY column_name",
    )


def _columns_named(database_url: str, *names: str) -> list[Any]:
    return [column for column in _user_columns(database_url) if column[0] in names]


def _table_exists(database_url: str, table_name: str) -> bool:
    query = (
        "SELECT 1 FROM information_schema.tables "  # noqa: S608
        f"WHERE table_name = '{table_name}'"
    )
    return bool(_run_sql(database_url, query))


def _schema_objects(database_url: str) -> set[str]:
    """Name every table, index, constraint, trigger and function of the schema.

    The table in which Alembic records the revision is left out.
    """
    names = _run_sql(
        database_url,
        "SELECT relname FROM pg_class WHERE relnamespace = 'public'::regnamespace "
        "UNION SELECT conname FROM pg_constraint "
        "WHERE connamespace = 'public'::regnamespace "
        "UNION SELECT tgname FROM pg_trigger "
        "UNION SELECT proname FROM pg_proc "
        "WHERE pronamespace = 'public'::regnamespace",
    )
    return {name for (name,) in names if not name.startswith("alembic_version")}


@pytest.fixture
def restored_to_head(alembic_config: Config, test_database_url: str) -> Generator[None]:
    """Let a test move the shared database through revisions, then rebuild it.

    It starts again from an empty schema: a migration with a defect may leave
    one that cannot be upgraded, and a user left by the test would break others.
    """
    yield
    _run_sql(test_database_url, "DROP SCHEMA public CASCADE")
    _run_sql(test_database_url, "CREATE SCHEMA public")
    command.upgrade(alembic_config, "head")


@pytest.mark.usefixtures("restored_to_head")
def test_users_migration_downgrade_removes_everything_the_migration_created(
    alembic_config: Config, test_database_url: str
) -> None:
    command.downgrade(alembic_config, _USERS_REVISION)
    assert _schema_objects(test_database_url) >= {
        "users",
        "ck_users_version_positive",
        "trg_users_last_modification_time",
        "set_users_last_modification_time",
    }

    command.downgrade(alembic_config, "base")

    assert _schema_objects(test_database_url) == set()


@pytest.mark.usefixtures("restored_to_head")
def test_verifier_migration_resets_users_and_replaces_the_auth_hash_column(
    alembic_config: Config, test_database_url: str
) -> None:
    """ADR-010: stored PHC strings cannot become verifiers, so users are reset."""
    command.downgrade(
        alembic_config, _revision_before(alembic_config, _VERIFIER_REVISION)
    )
    _insert_placeholder_user(test_database_url)
    assert _count_users(test_database_url) == 1

    command.upgrade(alembic_config, _VERIFIER_REVISION)

    assert _count_users(test_database_url) == 0
    assert _columns_named(
        test_database_url, "server_auth_hash", "authentication_verifier"
    ) == [("authentication_verifier", 44, "NO")]


@pytest.mark.usefixtures("restored_to_head")
def test_verifier_migration_downgrade_resets_users_and_restores_the_auth_hash(
    alembic_config: Config, test_database_url: str
) -> None:
    """Verifiers cannot become PHC strings either, so the downgrade resets too."""
    command.downgrade(alembic_config, _VERIFIER_REVISION)
    _insert_placeholder_user(test_database_url)
    assert _count_users(test_database_url) == 1

    command.downgrade(
        alembic_config, _revision_before(alembic_config, _VERIFIER_REVISION)
    )

    assert _count_users(test_database_url) == 0
    assert _columns_named(
        test_database_url, "server_auth_hash", "authentication_verifier"
    ) == [("server_auth_hash", None, "NO")]


@pytest.mark.usefixtures("restored_to_head")
def test_blind_index_migration_resets_users_and_replaces_the_unkeyed_hash(
    alembic_config: Config, test_database_url: str
) -> None:
    """ADR-009: unkeyed hashes cannot be re-indexed without the usernames."""
    command.downgrade(
        alembic_config, _revision_before(alembic_config, _BLIND_INDEX_REVISION)
    )
    _insert_placeholder_user(test_database_url)
    assert _count_users(test_database_url) == 1

    command.upgrade(alembic_config, _BLIND_INDEX_REVISION)

    assert _count_users(test_database_url) == 0
    assert _columns_named(test_database_url, "username", "username_index") == [
        ("username_index", 44, "NO")
    ]


@pytest.mark.usefixtures("restored_to_head")
def test_blind_index_migration_downgrade_resets_users_and_restores_the_unkeyed_hash(
    alembic_config: Config, test_database_url: str
) -> None:
    """Indexes cannot become unkeyed hashes either, so the downgrade resets too."""
    command.downgrade(alembic_config, _BLIND_INDEX_REVISION)
    _insert_placeholder_user(test_database_url)
    assert _count_users(test_database_url) == 1

    command.downgrade(
        alembic_config, _revision_before(alembic_config, _BLIND_INDEX_REVISION)
    )

    assert _count_users(test_database_url) == 0
    assert _columns_named(test_database_url, "username", "username_index") == [
        ("username", 44, "NO")
    ]


@pytest.mark.usefixtures("restored_to_head")
def test_sessions_migration_creates_the_sessions_table(
    alembic_config: Config, test_database_url: str
) -> None:
    """ADR-011: sessions are persisted server-side, keyed by their token hash."""
    command.downgrade(
        alembic_config, _revision_before(alembic_config, _SESSIONS_REVISION)
    )
    assert not _table_exists(test_database_url, "sessions")

    command.upgrade(alembic_config, _SESSIONS_REVISION)

    assert _run_sql(
        test_database_url,
        "SELECT column_name, character_maximum_length, is_nullable "
        "FROM information_schema.columns WHERE table_name = 'sessions' "
        "ORDER BY column_name",
    ) == [
        ("issued_at", None, "NO"),
        ("last_used_at", None, "NO"),
        ("token_hash", 44, "NO"),
        ("user_id", None, "NO"),
    ]


@pytest.mark.usefixtures("restored_to_head")
def test_sessions_migration_keeps_the_existing_users(
    alembic_config: Config, test_database_url: str
) -> None:
    command.downgrade(
        alembic_config, _revision_before(alembic_config, _SESSIONS_REVISION)
    )
    _insert_placeholder_user(test_database_url)
    users = _run_sql(test_database_url, "SELECT * FROM users")
    assert len(users) == 1

    command.upgrade(alembic_config, _SESSIONS_REVISION)

    assert _run_sql(test_database_url, "SELECT * FROM users") == users


@pytest.mark.usefixtures("restored_to_head")
def test_sessions_migration_downgrade_keeps_the_existing_users(
    alembic_config: Config, test_database_url: str
) -> None:
    command.downgrade(alembic_config, _SESSIONS_REVISION)
    _insert_placeholder_user(test_database_url)
    users = _run_sql(test_database_url, "SELECT * FROM users")
    assert len(users) == 1

    command.downgrade(
        alembic_config, _revision_before(alembic_config, _SESSIONS_REVISION)
    )

    assert _run_sql(test_database_url, "SELECT * FROM users") == users
