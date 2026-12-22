import base64
import hashlib
import uuid
from datetime import UTC, datetime, timedelta, timezone
from typing import Any

import pytest

from babylon.auth.domain.entities import (
    SESSION_ABSOLUTE_LIFETIME,
    SESSION_IDLE_TIMEOUT,
    Session,
)
from babylon.auth.domain.exceptions import InvalidSessionError, SessionValidationError
from babylon.auth.domain.value_objects import SessionTokenHash, UserId
from babylon.shared.domain.exceptions import DomainError

ISSUED_AT = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
ONE_SECOND = timedelta(seconds=1)
# Typed as Any because the type checker would reject it where it is used.
WRONG_TYPE_VALUE: Any = "value-of-the-wrong-type"


def _token_hash(seed: bytes = b"token") -> SessionTokenHash:
    return SessionTokenHash(base64.b64encode(hashlib.sha256(seed).digest()).decode())


def _session(
    last_used_at: datetime = ISSUED_AT,
    issued_at: datetime = ISSUED_AT,
    token_hash: SessionTokenHash | None = None,
    user_id: UserId | None = None,
) -> Session:
    return Session(
        token_hash=token_hash or _token_hash(),
        user_id=user_id or UserId(uuid.uuid7()),
        issued_at=issued_at,
        last_used_at=last_used_at,
    )


class TestSessionLifetimePolicy:
    def test_the_idle_timeout_is_15_minutes(self) -> None:
        assert SESSION_IDLE_TIMEOUT.total_seconds() == 15 * 60

    def test_the_absolute_lifetime_is_4_hours(self) -> None:
        assert SESSION_ABSOLUTE_LIFETIME.total_seconds() == 4 * 60 * 60


class TestSessionCreation:
    def test_a_session_exposes_the_values_it_was_built_with(self) -> None:
        token_hash = _token_hash()
        user_id = UserId(uuid.uuid7())
        last_used_at = ISSUED_AT + timedelta(minutes=3)

        session = Session(token_hash, user_id, ISSUED_AT, last_used_at)

        assert session.token_hash == token_hash
        assert session.user_id == user_id
        assert session.issued_at == ISSUED_AT
        assert session.last_used_at == last_used_at

    @pytest.mark.parametrize(
        ("argument", "reason"),
        [
            pytest.param(
                "token_hash", "token_hash must be a SessionTokenHash", id="token_hash"
            ),
            pytest.param("user_id", "user_id must be a UserId", id="user_id"),
            pytest.param("issued_at", "issued_at must be a datetime", id="issued_at"),
            pytest.param(
                "last_used_at", "last_used_at must be a datetime", id="last_used_at"
            ),
        ],
    )
    def test_an_argument_of_the_wrong_type_is_rejected(
        self, argument: str, reason: str
    ) -> None:
        with pytest.raises(
            SessionValidationError, match=f"^Validation failed for Session: {reason}$"
        ):
            _session(**{argument: WRONG_TYPE_VALUE})

    @pytest.mark.parametrize(
        "argument", ["token_hash", "user_id", "issued_at", "last_used_at"]
    )
    def test_a_type_error_does_not_contain_the_rejected_value(
        self, argument: str
    ) -> None:
        """The exception handlers send the message of a validation error to clients."""
        with pytest.raises(SessionValidationError) as error:
            _session(**{argument: WRONG_TYPE_VALUE})

        assert WRONG_TYPE_VALUE not in str(error.value)

    @pytest.mark.parametrize("argument", ["issued_at", "last_used_at"])
    def test_a_naive_datetime_is_rejected(self, argument: str) -> None:
        naive_datetime: Any = ISSUED_AT.replace(tzinfo=None)

        with pytest.raises(
            SessionValidationError, match=f"{argument} must be timezone-aware"
        ):
            _session(**{argument: naive_datetime})

    def test_a_last_use_before_the_issue_time_is_rejected(self) -> None:
        with pytest.raises(
            SessionValidationError, match="last_used_at must not precede issued_at"
        ):
            _session(last_used_at=ISSUED_AT - ONE_SECOND)


class TestSessionOpening:
    def test_an_opened_session_is_issued_and_last_used_now(self) -> None:
        token_hash = _token_hash()
        user_id = UserId(uuid.uuid7())

        session = Session.open(token_hash, user_id, ISSUED_AT)

        assert session.token_hash == token_hash
        assert session.user_id == user_id
        assert session.issued_at == ISSUED_AT
        assert session.last_used_at == ISSUED_AT


class TestSessionExpiry:
    def test_a_fresh_session_is_not_expired(self) -> None:
        assert not _session().is_expired(ISSUED_AT)

    def test_a_session_is_valid_one_second_before_the_idle_timeout(self) -> None:
        session = _session()

        assert not session.is_expired(ISSUED_AT + SESSION_IDLE_TIMEOUT - ONE_SECOND)

    def test_a_session_expires_exactly_when_the_idle_timeout_is_reached(self) -> None:
        session = _session()

        assert session.is_expired(ISSUED_AT + SESSION_IDLE_TIMEOUT)

    def test_a_session_is_still_expired_one_second_after_the_idle_timeout(self) -> None:
        session = _session()

        assert session.is_expired(ISSUED_AT + SESSION_IDLE_TIMEOUT + ONE_SECOND)

    def test_the_idle_timeout_is_measured_from_the_last_use(self) -> None:
        last_used_at = ISSUED_AT + timedelta(hours=1)
        session = _session(last_used_at=last_used_at)

        assert not session.is_expired(last_used_at + SESSION_IDLE_TIMEOUT - ONE_SECOND)
        assert session.is_expired(last_used_at + SESSION_IDLE_TIMEOUT)

    def test_a_session_is_valid_one_second_before_the_absolute_lifetime(self) -> None:
        now = ISSUED_AT + SESSION_ABSOLUTE_LIFETIME - ONE_SECOND
        session = _session(last_used_at=now)

        assert not session.is_expired(now)

    def test_a_session_expires_at_the_absolute_lifetime_even_if_used_just_before(
        self,
    ) -> None:
        now = ISSUED_AT + SESSION_ABSOLUTE_LIFETIME
        session = _session(last_used_at=now - ONE_SECOND)

        assert session.is_expired(now)

    def test_a_session_is_still_expired_one_second_after_the_absolute_lifetime(
        self,
    ) -> None:
        end_of_lifetime = ISSUED_AT + SESSION_ABSOLUTE_LIFETIME
        session = _session(last_used_at=end_of_lifetime - ONE_SECOND)

        assert session.is_expired(end_of_lifetime + ONE_SECOND)

    def test_a_session_is_expired_regardless_of_the_time_zone_of_now(self) -> None:
        plus_two = timezone(timedelta(hours=2))
        now = (ISSUED_AT + SESSION_IDLE_TIMEOUT).astimezone(plus_two)

        assert _session().is_expired(now)

    def test_a_naive_now_is_rejected(self) -> None:
        with pytest.raises(SessionValidationError, match="now must be timezone-aware"):
            _session().is_expired(ISSUED_AT.replace(tzinfo=None))

    def test_a_now_that_is_not_a_datetime_is_rejected(self) -> None:
        text: Any = "2026-01-01T12:05:00Z"

        with pytest.raises(SessionValidationError, match="now must be a datetime"):
            _session().is_expired(text)


class TestSessionRecordingInterval:
    def test_recording_is_due_a_minute_after_the_last_use(self) -> None:
        # The specification allows at most a minute of tolerance on the idle timeout.
        now = ISSUED_AT + timedelta(minutes=1)

        assert _session().is_use_recording_due(now)

    def test_recording_is_still_due_one_second_after_a_minute_has_passed(self) -> None:
        now = ISSUED_AT + timedelta(minutes=1) + ONE_SECOND

        assert _session().is_use_recording_due(now)

    def test_recording_is_not_due_one_second_before_a_minute_has_passed(self) -> None:
        last_used_at = ISSUED_AT + timedelta(minutes=5)
        session = _session(last_used_at=last_used_at)

        assert not session.is_use_recording_due(
            last_used_at + timedelta(minutes=1) - ONE_SECOND
        )

    def test_a_naive_now_is_rejected(self) -> None:
        with pytest.raises(SessionValidationError, match="now must be timezone-aware"):
            _session().is_use_recording_due(ISSUED_AT.replace(tzinfo=None))

    def test_a_now_that_is_not_a_datetime_is_rejected(self) -> None:
        text: Any = "2026-01-01T12:05:00Z"

        with pytest.raises(SessionValidationError, match="now must be a datetime"):
            _session().is_use_recording_due(text)


class TestSessionRecordUse:
    def test_a_recorded_use_keeps_the_issue_time(self) -> None:
        session = _session()

        session.record_use(ISSUED_AT + timedelta(minutes=5))

        assert session.issued_at == ISSUED_AT

    def test_a_recorded_use_restarts_the_idle_timeout(self) -> None:
        session = _session()
        now = ISSUED_AT + timedelta(minutes=10)

        session.record_use(now)

        assert not session.is_expired(now + SESSION_IDLE_TIMEOUT - ONE_SECOND)
        assert session.is_expired(now + SESSION_IDLE_TIMEOUT)

    def test_a_use_before_the_last_one_is_rejected(self) -> None:
        last_used_at = ISSUED_AT + timedelta(minutes=5)
        session = _session(last_used_at=last_used_at)

        with pytest.raises(
            SessionValidationError, match="now must not precede the last use"
        ):
            session.record_use(last_used_at - ONE_SECOND)

    def test_a_naive_now_is_rejected(self) -> None:
        with pytest.raises(SessionValidationError, match="now must be timezone-aware"):
            _session().record_use(ISSUED_AT.replace(tzinfo=None))

    def test_a_now_that_is_not_a_datetime_is_rejected(self) -> None:
        text: Any = "2026-01-01T12:05:00Z"

        with pytest.raises(SessionValidationError, match="now must be a datetime"):
            _session().record_use(text)

    def test_a_session_expired_by_the_idle_timeout_cannot_be_revived(self) -> None:
        with pytest.raises(InvalidSessionError):
            _session().record_use(ISSUED_AT + SESSION_IDLE_TIMEOUT)

    def test_a_session_expired_by_the_absolute_lifetime_cannot_be_revived(self) -> None:
        last_used_at = ISSUED_AT + SESSION_ABSOLUTE_LIFETIME - ONE_SECOND
        session = _session(last_used_at=last_used_at)

        with pytest.raises(InvalidSessionError):
            session.record_use(ISSUED_AT + SESSION_ABSOLUTE_LIFETIME)

    @pytest.mark.parametrize(
        ("last_used_at", "now"),
        [
            pytest.param(
                ISSUED_AT + timedelta(minutes=5),
                ISSUED_AT + timedelta(minutes=5) - ONE_SECOND,
                id="before-the-last-use",
            ),
            pytest.param(ISSUED_AT, ISSUED_AT.replace(tzinfo=None), id="naive"),
            pytest.param(ISSUED_AT, "2026-01-01T12:05:00Z", id="not-a-datetime"),
            pytest.param(
                ISSUED_AT, ISSUED_AT + SESSION_IDLE_TIMEOUT, id="idle-expired"
            ),
            pytest.param(
                ISSUED_AT + SESSION_ABSOLUTE_LIFETIME - ONE_SECOND,
                ISSUED_AT + SESSION_ABSOLUTE_LIFETIME,
                id="absolute-expired",
            ),
        ],
    )
    def test_a_rejected_use_leaves_the_session_unchanged(
        self, last_used_at: datetime, now: Any
    ) -> None:
        session = _session(last_used_at=last_used_at)

        with pytest.raises(DomainError):
            session.record_use(now)

        assert session.issued_at == ISSUED_AT
        assert session.last_used_at == last_used_at

    def test_a_use_one_second_before_the_idle_timeout_is_recorded(self) -> None:
        session = _session()
        now = ISSUED_AT + SESSION_IDLE_TIMEOUT - ONE_SECOND

        session.record_use(now)

        assert session.last_used_at == now

    def test_a_use_one_second_before_the_absolute_lifetime_is_recorded(self) -> None:
        now = ISSUED_AT + SESSION_ABSOLUTE_LIFETIME - ONE_SECOND
        session = _session(last_used_at=now - ONE_SECOND)

        session.record_use(now)

        assert session.last_used_at == now

    def test_a_use_at_the_very_instant_of_the_last_one_is_accepted(self) -> None:
        last_used_at = ISSUED_AT + timedelta(minutes=5)
        session = _session(last_used_at=last_used_at)

        session.record_use(last_used_at)

        assert session.last_used_at == last_used_at


class TestSessionIdentity:
    def test_sessions_with_the_same_token_hash_are_the_same_entity(self) -> None:
        first = _session(token_hash=_token_hash(b"same"))
        second = _session(
            token_hash=_token_hash(b"same"),
            issued_at=ISSUED_AT + timedelta(minutes=1),
            last_used_at=ISSUED_AT + timedelta(minutes=3),
        )

        assert first == second
        assert hash(first) == hash(second)

    def test_sessions_with_different_token_hashes_are_different_entities(self) -> None:
        assert _session(token_hash=_token_hash(b"one")) != _session(
            token_hash=_token_hash(b"two")
        )


class TestSessionRepresentation:
    def test_the_representation_of_a_session_does_not_show_its_token_hash(
        self,
    ) -> None:
        """An entity may end up in a log or in a traceback."""
        token_hash = _token_hash()
        session = _session(token_hash=token_hash)

        assert token_hash.value not in repr(session)
        assert token_hash.value not in str(session)
