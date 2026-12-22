from collections.abc import Callable

import pytest
from pydantic import SecretStr, ValidationError

from babylon.shared.infrastructure.config import _INDEPENDENT_SECRETS, Settings
from tests.settings_environment import (
    AUTH_PEPPER,
    DATABASE_CREDENTIAL,
    DATABASE_URL,
    FALLBACK_SALT_KEY,
    USERNAME_PEPPER,
    set_settings_environment,
)

# Settings field of every server secret, with its value in the environment.
SECRETS = {
    "fallback_salt_key": FALLBACK_SALT_KEY,
    "auth_pepper": AUTH_PEPPER,
    "username_pepper": USERNAME_PEPPER,
}
TOO_SHORT_VALUE = "short-secret-key"


@pytest.fixture(autouse=True)
def valid_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Start every test from valid settings, isolated from the developer's own."""
    set_settings_environment(monkeypatch)


class TestDatabaseUrl:
    def test_database_url_is_read_from_the_environment(self) -> None:
        settings = Settings(_env_file=None)

        assert str(settings.database_url.get_secret_value()) == DATABASE_URL

    @pytest.mark.parametrize(
        "represent",
        [repr, str, Settings.model_dump_json],
        ids=["repr", "str", "model_dump_json"],
    )
    def test_database_password_is_not_exposed_by_a_representation(
        self, represent: Callable[[Settings], str]
    ) -> None:
        settings = Settings(_env_file=None)

        assert DATABASE_CREDENTIAL not in represent(settings)

    # The URLs are short on purpose: pydantic truncates a long input it echoes,
    # which would hide the credential and let a leak pass.
    @pytest.mark.parametrize(
        "malformed_url",
        [
            f"mysql://u:{DATABASE_CREDENTIAL}@h/db",
            f"postgresql://u:{DATABASE_CREDENTIAL}@h:99999/db",
            DATABASE_CREDENTIAL,
        ],
        ids=["wrong scheme", "invalid port", "not a url"],
    )
    def test_malformed_database_url_is_rejected_without_echoing_it(
        self, monkeypatch: pytest.MonkeyPatch, malformed_url: str
    ) -> None:
        monkeypatch.setenv("DATABASE_URL", malformed_url)

        with pytest.raises(ValidationError) as error_info:
            Settings(_env_file=None)

        assert [error["loc"] for error in error_info.value.errors()] == [
            ("database_url",)
        ]
        assert DATABASE_CREDENTIAL not in str(error_info.value)

    def test_missing_database_url_is_rejected(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("DATABASE_URL")

        with pytest.raises(ValidationError) as error_info:
            Settings(_env_file=None)

        assert [error["loc"] for error in error_info.value.errors()] == [
            ("database_url",)
        ]


@pytest.mark.parametrize("secret", SECRETS)
class TestServerSecrets:
    """Every server secret is held to the same rules."""

    def test_a_secret_is_read_from_the_environment(self, secret: str) -> None:
        settings = Settings(_env_file=None)

        assert getattr(settings, secret).get_secret_value() == SECRETS[secret]

    def test_a_missing_secret_is_rejected(
        self, monkeypatch: pytest.MonkeyPatch, secret: str
    ) -> None:
        monkeypatch.delenv(secret.upper())

        with pytest.raises(ValidationError) as error_info:
            Settings(_env_file=None)

        assert [error["loc"] for error in error_info.value.errors()] == [(secret,)]

    def test_a_rejected_secret_is_not_echoed(
        self, monkeypatch: pytest.MonkeyPatch, secret: str
    ) -> None:
        monkeypatch.setenv(secret.upper(), TOO_SHORT_VALUE)

        with pytest.raises(ValidationError) as error_info:
            Settings(_env_file=None)

        assert TOO_SHORT_VALUE not in str(error_info.value)

    @pytest.mark.parametrize("length", [0, 31])
    def test_a_secret_shorter_than_32_characters_is_rejected(
        self, monkeypatch: pytest.MonkeyPatch, secret: str, length: int
    ) -> None:
        monkeypatch.setenv(secret.upper(), "s" * length)

        with pytest.raises(ValidationError) as error_info:
            Settings(_env_file=None)

        assert [error["loc"] for error in error_info.value.errors()] == [(secret,)]

    def test_a_secret_of_32_characters_is_accepted(
        self, monkeypatch: pytest.MonkeyPatch, secret: str
    ) -> None:
        monkeypatch.setenv(secret.upper(), "s" * 32)

        settings = Settings(_env_file=None)

        assert getattr(settings, secret).get_secret_value() == "s" * 32

    def test_a_secret_is_not_exposed_by_a_representation(self, secret: str) -> None:
        settings = Settings(_env_file=None)

        assert SECRETS[secret] not in repr(settings)


class TestSecretIndependence:
    """Server secrets must be independent: a reused value is rejected."""

    def test_every_secret_setting_is_checked_for_independence(self) -> None:
        secret_fields = {
            name
            for name, field in Settings.model_fields.items()
            if field.annotation is SecretStr
        }

        assert set(_INDEPENDENT_SECRETS) == secret_fields

    def test_distinct_secrets_are_accepted(self) -> None:
        Settings(_env_file=None)

    def test_a_reused_secret_is_rejected_naming_the_variables_but_not_the_value(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("AUTH_PEPPER", FALLBACK_SALT_KEY)

        with pytest.raises(ValidationError) as error_info:
            Settings(_env_file=None)

        message = str(error_info.value)
        assert "AUTH_PEPPER must differ from FALLBACK_SALT_KEY." in message
        assert FALLBACK_SALT_KEY not in message

    def test_a_reused_username_pepper_is_rejected_naming_the_variables(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setenv("USERNAME_PEPPER", AUTH_PEPPER)

        with pytest.raises(ValidationError) as error_info:
            Settings(_env_file=None)

        message = str(error_info.value)
        assert "USERNAME_PEPPER must differ from AUTH_PEPPER." in message
        assert AUTH_PEPPER not in message
