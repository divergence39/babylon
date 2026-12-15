import pytest
from pydantic import ValidationError

from babylon.shared.infrastructure.config import Settings

DATABASE_URL = "postgresql+asyncpg://user:password@localhost/dbname"
VALID_KEY = "valid-key-" + "x" * 30
TOO_SHORT_KEY = "short-secret-key"


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the developer's environment from influencing the settings."""
    monkeypatch.setenv("DATABASE_URL", DATABASE_URL)
    monkeypatch.delenv("FALLBACK_SALT_KEY", raising=False)


class TestDatabaseUrl:
    def test_database_url_is_read_from_the_environment(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("FALLBACK_SALT_KEY", VALID_KEY)

        settings = Settings(_env_file=None)

        assert str(settings.database_url) == DATABASE_URL

    def test_missing_database_url_is_rejected(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("DATABASE_URL")
        monkeypatch.setenv("FALLBACK_SALT_KEY", VALID_KEY)

        with pytest.raises(ValidationError) as error_info:
            Settings(_env_file=None)

        assert [error["loc"] for error in error_info.value.errors()] == [
            ("database_url",)
        ]


class TestFallbackSaltKey:
    def test_missing_key_is_rejected(self) -> None:
        with pytest.raises(ValidationError):
            Settings(_env_file=None)

    def test_too_short_key_is_rejected_without_echoing_its_value(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("FALLBACK_SALT_KEY", TOO_SHORT_KEY)

        with pytest.raises(ValidationError) as error_info:
            Settings(_env_file=None)

        assert TOO_SHORT_KEY not in str(error_info.value)

    def test_valid_key_is_not_exposed_by_repr(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("FALLBACK_SALT_KEY", VALID_KEY)

        settings = Settings(_env_file=None)

        assert VALID_KEY not in repr(settings)
        assert settings.fallback_salt_key.get_secret_value() == VALID_KEY
