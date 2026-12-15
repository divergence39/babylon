import pytest
from alembic import command
from alembic.config import Config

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
