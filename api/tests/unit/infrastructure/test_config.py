import pytest
from pydantic import SecretStr, ValidationError

from babylon.shared.infrastructure.config import _INDEPENDENT_SECRETS, Settings

DATABASE_URL = "postgresql+asyncpg://user:password@localhost/dbname"
VALID_KEY = "valid-key-" + "x" * 30
VALID_AUTH_PEPPER = "valid-pepper-" + "p" * 30
TOO_SHORT_KEY = "short-secret-key"


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the developer's environment from influencing the settings."""
    monkeypatch.setenv("DATABASE_URL", DATABASE_URL)
    monkeypatch.delenv("FALLBACK_SALT_KEY", raising=False)
    monkeypatch.delenv("AUTH_PEPPER", raising=False)


@pytest.fixture
def valid_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    """Provide every required secret with a valid, distinct value."""
    monkeypatch.setenv("FALLBACK_SALT_KEY", VALID_KEY)
    monkeypatch.setenv("AUTH_PEPPER", VALID_AUTH_PEPPER)


@pytest.mark.usefixtures("valid_secrets")
class TestDatabaseUrl:
    def test_database_url_is_read_from_the_environment(self) -> None:
        settings = Settings(_env_file=None)

        assert str(settings.database_url) == DATABASE_URL

    def test_missing_database_url_is_rejected(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("DATABASE_URL")

        with pytest.raises(ValidationError) as error_info:
            Settings(_env_file=None)

        assert [error["loc"] for error in error_info.value.errors()] == [
            ("database_url",)
        ]


@pytest.mark.usefixtures("valid_secrets")
class TestFallbackSaltKey:
    def test_missing_key_is_rejected(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("FALLBACK_SALT_KEY")

        with pytest.raises(ValidationError):
            Settings(_env_file=None)

    def test_too_short_key_is_rejected_without_echoing_its_value(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("FALLBACK_SALT_KEY", TOO_SHORT_KEY)

        with pytest.raises(ValidationError) as error_info:
            Settings(_env_file=None)

        assert TOO_SHORT_KEY not in str(error_info.value)

    def test_valid_key_is_not_exposed_by_repr(self) -> None:
        settings = Settings(_env_file=None)

        assert VALID_KEY not in repr(settings)
        assert settings.fallback_salt_key.get_secret_value() == VALID_KEY


@pytest.mark.usefixtures("valid_secrets")
class TestAuthPepper:
    def test_missing_pepper_is_rejected(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.delenv("AUTH_PEPPER")

        with pytest.raises(ValidationError) as error_info:
            Settings(_env_file=None)

        assert [error["loc"] for error in error_info.value.errors()] == [
            ("auth_pepper",)
        ]

    def test_too_short_pepper_is_rejected_without_echoing_its_value(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("AUTH_PEPPER", TOO_SHORT_KEY)

        with pytest.raises(ValidationError) as error_info:
            Settings(_env_file=None)

        assert TOO_SHORT_KEY not in str(error_info.value)

    def test_valid_pepper_is_not_exposed_by_repr(self) -> None:
        settings = Settings(_env_file=None)

        assert VALID_AUTH_PEPPER not in repr(settings)
        assert settings.auth_pepper.get_secret_value() == VALID_AUTH_PEPPER


@pytest.mark.usefixtures("valid_secrets")
class TestSecretIndependence:
    """Leaking one server secret must never weaken what another one protects."""

    def test_every_secret_setting_is_checked_for_independence(self) -> None:
        secret_fields = {
            name
            for name, field in Settings.model_fields.items()
            if field.annotation is SecretStr
        }

        assert set(_INDEPENDENT_SECRETS) == secret_fields

    def test_distinct_secrets_are_accepted(self) -> None:
        settings = Settings(_env_file=None)

        assert (
            settings.auth_pepper.get_secret_value()
            != settings.fallback_salt_key.get_secret_value()
        )

    def test_a_reused_secret_is_rejected_naming_the_variables_but_not_the_value(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("AUTH_PEPPER", VALID_KEY)

        with pytest.raises(ValidationError) as error_info:
            Settings(_env_file=None)

        message = str(error_info.value)
        assert "AUTH_PEPPER must differ from FALLBACK_SALT_KEY." in message
        assert VALID_KEY not in message
