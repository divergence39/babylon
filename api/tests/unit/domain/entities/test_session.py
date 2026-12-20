import base64
import hashlib
import uuid
from datetime import UTC, datetime, timedelta, timezone
from typing import Any, cast

import pytest

from babylon.auth.domain.entities import (
    SESSION_ABSOLUTE_LIFETIME,
    SESSION_IDLE_TIMEOUT,
    SESSION_USE_RECORDING_INTERVAL,
    Session,
)
from babylon.auth.domain.exceptions import InvalidSessionError, SessionValidationError
from babylon.auth.domain.value_objects import SessionTokenHash, UserId

ISSUED_AT = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
ONE_SECOND = timedelta(seconds=1)


def _token_hash(seed: bytes = b"token") -> SessionTokenHash:
    return SessionTokenHash(base64.b64encode(hashlib.sha256(seed).digest()).decode())


def _session(
    last_used_at: datetime = ISSUED_AT,
    issued_at: datetime = ISSUED_AT,
    token_hash: SessionTokenHash | None = None,
) -> Session:
    return Session(
        token_hash=token_hash or _token_hash(),
        user_id=UserId(uuid.uuid7()),
        issued_at=issued_at,
        last_used_at=last_used_at,
    )


class TestSessionLifetimePolicy:
    def test_idle_timeout_is_15_minutes(self) -> None:
        assert SESSION_IDLE_TIMEOUT.total_seconds() == 15 * 60

    def test_absolute_lifetime_is_4_hours(self) -> None:
        assert SESSION_ABSOLUTE_LIFETIME.total_seconds() == 4 * 60 * 60

    def test_use_recording_interval_is_1_minute(self) -> None:
        assert SESSION_USE_RECORDING_INTERVAL.total_seconds() == 60


class TestSessionCreation:
    def test_exposes_the_values_it_was_built_with(self) -> None:
        token_hash = _token_hash()
        user_id = UserId(uuid.uuid7())
        last_used_at = ISSUED_AT + timedelta(minutes=3)

        session = Session(token_hash, user_id, ISSUED_AT, last_used_at)

        assert session.token_hash == token_hash
        assert session.user_id == user_id
        assert session.issued_at == ISSUED_AT
        assert session.last_used_at == last_used_at

    @pytest.mark.parametrize(
        "field_name", ["token_hash", "user_id", "issued_at", "last_used_at"]
    )
    def test_rejects_a_value_of_the_wrong_type(self, field_name: str) -> None:
        arguments: dict[str, Any] = {
            "token_hash": _token_hash(),
            "user_id": UserId(uuid.uuid7()),
            "issued_at": ISSUED_AT,
            "last_used_at": ISSUED_AT,
        }
        arguments[field_name] = "not-the-right-type"

        with pytest.raises(SessionValidationError):
            Session(**arguments)

    @pytest.mark.parametrize("field_name", ["issued_at", "last_used_at"])
    def test_rejects_a_naive_datetime(self, field_name: str) -> None:
        arguments: dict[str, Any] = {
            "token_hash": _token_hash(),
            "user_id": UserId(uuid.uuid7()),
            "issued_at": ISSUED_AT,
            "last_used_at": ISSUED_AT,
        }
        arguments[field_name] = ISSUED_AT.replace(tzinfo=None)

        with pytest.raises(SessionValidationError):
            Session(**arguments)

    def test_accepts_an_aware_datetime_in_another_time_zone(self) -> None:
        plus_two = timezone(timedelta(hours=2))

        session = _session(
            issued_at=ISSUED_AT.astimezone(plus_two),
            last_used_at=ISSUED_AT.astimezone(plus_two),
        )

        assert session.issued_at == ISSUED_AT

    def test_rejects_a_last_use_before_the_issue_time(self) -> None:
        with pytest.raises(SessionValidationError):
            _session(last_used_at=ISSUED_AT - ONE_SECOND)


class TestSessionExpiry:
    def test_a_fresh_session_is_not_expired(self) -> None:
        assert not _session().is_expired(ISSUED_AT)

    def test_is_valid_one_second_before_the_idle_timeout(self) -> None:
        session = _session()

        assert not session.is_expired(ISSUED_AT + SESSION_IDLE_TIMEOUT - ONE_SECOND)

    def test_expires_exactly_when_the_idle_timeout_is_reached(self) -> None:
        session = _session()

        assert session.is_expired(ISSUED_AT + SESSION_IDLE_TIMEOUT)

    def test_idle_timeout_is_measured_from_the_last_use(self) -> None:
        last_used_at = ISSUED_AT + timedelta(hours=1)
        session = _session(last_used_at=last_used_at)

        assert not session.is_expired(last_used_at + SESSION_IDLE_TIMEOUT - ONE_SECOND)
        assert session.is_expired(last_used_at + SESSION_IDLE_TIMEOUT)

    def test_is_valid_one_second_before_the_absolute_lifetime(self) -> None:
        now = ISSUED_AT + SESSION_ABSOLUTE_LIFETIME - ONE_SECOND
        session = _session(last_used_at=now)

        assert not session.is_expired(now)

    def test_expires_at_the_absolute_lifetime_even_if_used_just_before(self) -> None:
        now = ISSUED_AT + SESSION_ABSOLUTE_LIFETIME
        session = _session(last_used_at=now - ONE_SECOND)

        assert session.is_expired(now)

    def test_is_expired_regardless_of_the_time_zone_of_now(self) -> None:
        plus_two = timezone(timedelta(hours=2))
        now = (ISSUED_AT + SESSION_IDLE_TIMEOUT).astimezone(plus_two)

        assert _session().is_expired(now)

    def test_rejects_a_naive_now(self) -> None:
        with pytest.raises(SessionValidationError):
            _session().is_expired(ISSUED_AT.replace(tzinfo=None))


class TestSessionUseRecording:
    def test_is_not_due_right_after_the_last_use(self) -> None:
        assert not _session().is_use_recording_due(ISSUED_AT)

    def test_is_not_due_one_second_before_the_recording_interval(self) -> None:
        now = ISSUED_AT + SESSION_USE_RECORDING_INTERVAL - ONE_SECOND

        assert not _session().is_use_recording_due(now)

    def test_is_due_exactly_at_the_recording_interval(self) -> None:
        now = ISSUED_AT + SESSION_USE_RECORDING_INTERVAL

        assert _session().is_use_recording_due(now)

    def test_is_due_long_after_the_last_use(self) -> None:
        assert _session().is_use_recording_due(ISSUED_AT + timedelta(minutes=10))

    def test_rejects_a_naive_now(self) -> None:
        with pytest.raises(SessionValidationError):
            _session().is_use_recording_due(ISSUED_AT.replace(tzinfo=None))


class TestSessionRecordUse:
    def test_updates_the_time_of_last_use(self) -> None:
        session = _session()
        now = ISSUED_AT + timedelta(minutes=5)

        session.record_use(now)

        assert session.last_used_at == now

    def test_keeps_the_issue_time(self) -> None:
        session = _session()

        session.record_use(ISSUED_AT + timedelta(minutes=5))

        assert session.issued_at == ISSUED_AT

    def test_extends_the_idle_timeout_from_the_new_use(self) -> None:
        session = _session()
        now = ISSUED_AT + timedelta(minutes=10)

        session.record_use(now)

        assert not session.is_expired(now + SESSION_IDLE_TIMEOUT - ONE_SECOND)
        assert session.is_expired(now + SESSION_IDLE_TIMEOUT)

    def test_accepts_the_same_instant_as_the_last_use(self) -> None:
        session = _session()

        session.record_use(ISSUED_AT)

        assert session.last_used_at == ISSUED_AT

    def test_rejects_a_time_before_the_last_use_and_keeps_the_state(self) -> None:
        last_used_at = ISSUED_AT + timedelta(minutes=5)
        session = _session(last_used_at=last_used_at)

        with pytest.raises(SessionValidationError):
            session.record_use(last_used_at - ONE_SECOND)

        assert session.last_used_at == last_used_at

    def test_rejects_a_naive_now_and_keeps_the_state(self) -> None:
        session = _session()

        with pytest.raises(SessionValidationError):
            session.record_use(ISSUED_AT.replace(tzinfo=None))

        assert session.last_used_at == ISSUED_AT

    def test_rejects_a_value_that_is_not_a_datetime(self) -> None:
        with pytest.raises(SessionValidationError):
            _session().record_use(cast(datetime, "2026-01-01T12:05:00Z"))

    def test_refuses_to_revive_a_session_expired_by_idle_timeout(self) -> None:
        session = _session()

        with pytest.raises(InvalidSessionError):
            session.record_use(ISSUED_AT + SESSION_IDLE_TIMEOUT)

        assert session.last_used_at == ISSUED_AT

    def test_refuses_to_revive_a_session_expired_by_absolute_lifetime(self) -> None:
        last_used_at = ISSUED_AT + SESSION_ABSOLUTE_LIFETIME - ONE_SECOND
        session = _session(last_used_at=last_used_at)

        with pytest.raises(InvalidSessionError):
            session.record_use(ISSUED_AT + SESSION_ABSOLUTE_LIFETIME)

        assert session.last_used_at == last_used_at

    def test_records_a_use_one_second_before_the_idle_timeout(self) -> None:
        session = _session()
        now = ISSUED_AT + SESSION_IDLE_TIMEOUT - ONE_SECOND

        session.record_use(now)

        assert session.last_used_at == now


class TestSessionOpening:
    def test_opens_a_session_issued_and_last_used_now(self) -> None:
        token_hash = _token_hash()
        user_id = UserId(uuid.uuid7())

        session = Session.open(token_hash, user_id, ISSUED_AT)

        assert session.token_hash == token_hash
        assert session.user_id == user_id
        assert session.issued_at == ISSUED_AT
        assert session.last_used_at == ISSUED_AT

    def test_opens_a_session_that_is_not_expired(self) -> None:
        session = Session.open(_token_hash(), UserId(uuid.uuid7()), ISSUED_AT)

        assert not session.is_expired(ISSUED_AT)

    def test_rejects_a_naive_now(self) -> None:
        with pytest.raises(SessionValidationError):
            Session.open(
                _token_hash(),
                UserId(uuid.uuid7()),
                ISSUED_AT.replace(tzinfo=None),
            )


class TestSessionIdentity:
    def test_sessions_with_the_same_token_hash_are_the_same_entity(self) -> None:
        first = _session(token_hash=_token_hash(b"same"))
        second = _session(
            token_hash=_token_hash(b"same"),
            last_used_at=ISSUED_AT + timedelta(minutes=3),
        )

        assert first == second
        assert hash(first) == hash(second)

    def test_sessions_with_different_token_hashes_are_different_entities(self) -> None:
        assert _session(token_hash=_token_hash(b"one")) != _session(
            token_hash=_token_hash(b"two")
        )

    def test_a_session_is_not_equal_to_another_kind_of_object(self) -> None:
        assert _session() != "session"
