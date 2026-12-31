import logging
from http import HTTPStatus
from typing import Any

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from pydantic import BaseModel
from starlette.types import Message, Receive, Scope, Send

from babylon.shared.infrastructure.rate_limiter import RateLimit, RateLimiter
from babylon.shared.presentation.exception_handlers import register_exception_handlers
from babylon.shared.presentation.rate_limit_middleware import RateLimitMiddleware
from tests.fake_clock import FakeMonotonicClock

_LOGIN_LIMIT = RateLimit(name="login-limit", capacity=3, seconds_per_token=60)
_REGISTRATION_LIMIT = RateLimit(
    name="registration-limit", capacity=2, seconds_per_token=360
)
_GENERAL_CAPACITY = 60
_ADDRESS = "192.0.2.1"
_TOO_MANY_REQUESTS_BODY = {
    "code": "TOO_MANY_REQUESTS",
    "detail": "Too many requests. Try again later.",
}


class _Credentials(BaseModel):
    username: str


@pytest.fixture
def clock() -> FakeMonotonicClock:
    return FakeMonotonicClock()


@pytest.fixture
def processed() -> list[str]:
    """The requests that reached an endpoint."""
    return []


@pytest.fixture
def app(clock: FakeMonotonicClock, processed: list[str]) -> FastAPI:
    app = FastAPI()
    register_exception_handlers(app, error_details={})
    app.add_middleware(
        RateLimitMiddleware,
        limits={
            ("POST", "/login"): _LOGIN_LIMIT,
            ("POST", "/users"): _REGISTRATION_LIMIT,
        },
    )
    app.state.rate_limiter = RateLimiter(clock)

    @app.post("/login")
    def log_in(_credentials: _Credentials) -> None:
        processed.append("POST /login")

    @app.post("/users")
    def register() -> None:
        processed.append("POST /users")

    @app.get("/unlisted")
    def read_unlisted() -> None:
        processed.append("GET /unlisted")

    return app


def _client_at(app: FastAPI, address: str, port: int = 50_000) -> AsyncClient:
    # The server raises an unmapped error again once it has answered: without
    # raise_app_exceptions=False, the client would raise it instead of the response.
    return AsyncClient(
        base_url="http://testserver",
        transport=ASGITransport(
            app=app, client=(address, port), raise_app_exceptions=False
        ),
    )


class TestRejectionOverTheLimit:
    async def test_a_request_over_its_limit_answers_429_with_the_wait(
        self, app: FastAPI
    ) -> None:
        async with _client_at(app, _ADDRESS) as client:
            for _ in range(_LOGIN_LIMIT.capacity):
                response = await client.post("/login", json={"username": "alice"})
                assert response.status_code == HTTPStatus.OK

            response = await client.post("/login", json={"username": "alice"})

        assert response.status_code == HTTPStatus.TOO_MANY_REQUESTS
        assert response.json() == _TOO_MANY_REQUESTS_BODY
        assert response.headers["Content-Type"] == "application/json"
        assert response.headers["Retry-After"] == "60"

    async def test_the_client_is_served_again_after_the_announced_wait_not_before(
        self, app: FastAPI, clock: FakeMonotonicClock
    ) -> None:
        async with _client_at(app, _ADDRESS) as client:
            for _ in range(_LOGIN_LIMIT.capacity):
                await client.post("/login", json={"username": "alice"})
            clock.advance(seconds=14, nanoseconds=500_000_000)

            rejected = await client.post("/login", json={"username": "alice"})
            clock.advance(seconds=45)
            too_early = await client.post("/login", json={"username": "alice"})
            clock.advance(seconds=1)
            on_time = await client.post("/login", json={"username": "alice"})

        # 45.5 seconds are left, announced as a whole number that is long enough.
        assert rejected.headers["Retry-After"] == "46"
        assert too_early.status_code == HTTPStatus.TOO_MANY_REQUESTS
        assert too_early.headers["Retry-After"] == "1"
        assert on_time.status_code == HTTPStatus.OK

    async def test_a_rejected_request_never_reaches_the_endpoint(
        self, app: FastAPI, processed: list[str]
    ) -> None:
        async with _client_at(app, _ADDRESS) as client:
            for _ in range(_LOGIN_LIMIT.capacity):
                await client.post("/login", json={"username": "alice"})

            response = await client.post("/login", json={"username": "alice"})

        assert response.status_code == HTTPStatus.TOO_MANY_REQUESTS
        assert processed == ["POST /login"] * _LOGIN_LIMIT.capacity

    async def test_a_request_with_broken_json_counts_toward_the_limit(
        self, app: FastAPI
    ) -> None:
        async with _client_at(app, _ADDRESS) as client:
            for _ in range(_LOGIN_LIMIT.capacity):
                response = await client.post(
                    "/login",
                    content=b"{",
                    headers={"Content-Type": "application/json"},
                )
                assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT

            response = await client.post("/login", json={"username": "alice"})

        assert response.status_code == HTTPStatus.TOO_MANY_REQUESTS

    async def test_broken_json_over_the_limit_answers_429_rather_than_422(
        self, app: FastAPI
    ) -> None:
        async with _client_at(app, _ADDRESS) as client:
            for _ in range(_LOGIN_LIMIT.capacity):
                await client.post("/login", json={"username": "alice"})

            response = await client.post(
                "/login", content=b"{", headers={"Content-Type": "application/json"}
            )

        assert response.status_code == HTTPStatus.TOO_MANY_REQUESTS
        assert response.json() == _TOO_MANY_REQUESTS_BODY


class TestLimitOfARequest:
    async def test_each_listed_request_has_its_own_allowance(
        self, app: FastAPI
    ) -> None:
        async with _client_at(app, _ADDRESS) as client:
            for _ in range(_LOGIN_LIMIT.capacity):
                await client.post("/login", json={"username": "alice"})

            for _ in range(_REGISTRATION_LIMIT.capacity):
                response = await client.post("/users")
                assert response.status_code == HTTPStatus.OK
            rejected = await client.post("/users")

        assert rejected.status_code == HTTPStatus.TOO_MANY_REQUESTS
        assert rejected.headers["Retry-After"] == "360"

    async def test_a_query_string_does_not_change_the_limit_of_a_request(
        self, app: FastAPI
    ) -> None:
        async with _client_at(app, _ADDRESS) as client:
            for _ in range(_LOGIN_LIMIT.capacity):
                await client.post("/login", json={"username": "alice"})

            response = await client.post(
                "/login", params={"attempt": "4"}, json={"username": "alice"}
            )

        assert response.status_code == HTTPStatus.TOO_MANY_REQUESTS

    async def test_a_percent_encoded_path_falls_under_the_limit_of_its_endpoint(
        self, app: FastAPI, processed: list[str]
    ) -> None:
        async with _client_at(app, _ADDRESS) as client:
            for _ in range(_LOGIN_LIMIT.capacity):
                response = await client.post("/log%69n", json={"username": "alice"})
                assert response.status_code == HTTPStatus.OK

            response = await client.post("/log%69n", json={"username": "alice"})

        assert response.status_code == HTTPStatus.TOO_MANY_REQUESTS
        assert processed == ["POST /login"] * _LOGIN_LIMIT.capacity

    async def test_an_unlisted_request_is_allowed_60_at_once_then_one_per_second(
        self, app: FastAPI, clock: FakeMonotonicClock
    ) -> None:
        async with _client_at(app, _ADDRESS) as client:
            for _ in range(_GENERAL_CAPACITY):
                response = await client.get("/unlisted")
                assert response.status_code == HTTPStatus.OK
            over_the_limit = await client.get("/unlisted")

            clock.advance(seconds=1)
            after_one_second = await client.get("/unlisted")
            next_one = await client.get("/unlisted")

        assert over_the_limit.status_code == HTTPStatus.TOO_MANY_REQUESTS
        assert over_the_limit.json() == _TOO_MANY_REQUESTS_BODY
        assert over_the_limit.headers["Retry-After"] == "1"
        assert after_one_second.status_code == HTTPStatus.OK
        assert next_one.status_code == HTTPStatus.TOO_MANY_REQUESTS

    @pytest.mark.parametrize(
        ("method", "path"),
        [
            pytest.param("GET", "/unlisted", id="known-unlisted-path"),
            pytest.param("GET", "/unknown", id="unknown-path"),
            pytest.param("GET", "/login", id="listed-path-with-another-method"),
        ],
    )
    async def test_all_unlisted_requests_share_the_general_allowance(
        self, app: FastAPI, method: str, path: str
    ) -> None:
        async with _client_at(app, _ADDRESS) as client:
            for attempt in range(_GENERAL_CAPACITY // 3):
                await client.get("/unlisted")
                await client.get(f"/unknown-{attempt}")
                await client.get("/login")

            response = await client.request(method, path)

        assert response.status_code == HTTPStatus.TOO_MANY_REQUESTS

    async def test_listed_requests_leave_the_general_allowance_untouched(
        self, app: FastAPI
    ) -> None:
        async with _client_at(app, _ADDRESS) as client:
            for _ in range(_LOGIN_LIMIT.capacity):
                await client.post("/login", json={"username": "alice"})
            rejected = await client.post("/login", json={"username": "alice"})

            for _ in range(_GENERAL_CAPACITY):
                response = await client.get("/unlisted")
                assert response.status_code == HTTPStatus.OK

        assert rejected.status_code == HTTPStatus.TOO_MANY_REQUESTS

    async def test_unlisted_requests_leave_the_listed_allowances_untouched(
        self, app: FastAPI
    ) -> None:
        async with _client_at(app, _ADDRESS) as client:
            for _ in range(_GENERAL_CAPACITY):
                await client.get("/unlisted")
            rejected = await client.get("/unlisted")

            for _ in range(_LOGIN_LIMIT.capacity):
                response = await client.post("/login", json={"username": "alice"})
                assert response.status_code == HTTPStatus.OK

        assert rejected.status_code == HTTPStatus.TOO_MANY_REQUESTS


class TestClientIdentity:
    @pytest.mark.parametrize(
        ("first", "second"),
        [
            pytest.param("192.0.2.1", "192.0.2.2", id="ipv4-last-byte"),
            pytest.param("192.0.2.1", "198.51.100.1", id="ipv4-other-network"),
            pytest.param("2001:db8::1", "2001:db8:0:1::1", id="ipv6-64th-bit"),
            pytest.param("2001:db8::1", "2001:db8:1::1", id="ipv6-other-network"),
        ],
    )
    async def test_different_clients_have_separate_allowances(
        self, app: FastAPI, first: str, second: str
    ) -> None:
        async with _client_at(app, first) as client:
            for _ in range(_LOGIN_LIMIT.capacity):
                await client.post("/login", json={"username": "alice"})
            rejected = await client.post("/login", json={"username": "alice"})

        async with _client_at(app, second) as client:
            served = await client.post("/login", json={"username": "alice"})

        assert rejected.status_code == HTTPStatus.TOO_MANY_REQUESTS
        assert served.status_code == HTTPStatus.OK

    @pytest.mark.parametrize(
        ("first", "second"),
        [
            pytest.param("192.0.2.1", "192.0.2.1", id="ipv4-same-address"),
            pytest.param("2001:db8::1", "2001:db8::2", id="ipv6-last-bits"),
            pytest.param("2001:db8::1", "2001:db8::8000:0:0:1", id="ipv6-65th-bit"),
            pytest.param(
                "2001:db8::", "2001:db8::ffff:ffff:ffff:ffff", id="ipv6-whole-block"
            ),
        ],
    )
    async def test_the_same_client_keeps_its_allowance_across_connections(
        self, app: FastAPI, first: str, second: str
    ) -> None:
        async with _client_at(app, first, port=50_000) as client:
            for _ in range(_LOGIN_LIMIT.capacity):
                await client.post("/login", json={"username": "alice"})

        async with _client_at(app, second, port=50_001) as client:
            response = await client.post("/login", json={"username": "alice"})

        assert response.status_code == HTTPStatus.TOO_MANY_REQUESTS

    async def test_a_forwarded_for_header_does_not_give_a_new_allowance(
        self, app: FastAPI
    ) -> None:
        async with _client_at(app, _ADDRESS) as client:
            for _ in range(_LOGIN_LIMIT.capacity):
                await client.post("/login", json={"username": "alice"})

            response = await client.post(
                "/login",
                headers={"X-Forwarded-For": "198.51.100.1"},
                json={"username": "alice"},
            )

        assert response.status_code == HTTPStatus.TOO_MANY_REQUESTS

    @pytest.mark.parametrize(
        "connection",
        [
            pytest.param({}, id="no-client-entry"),
            pytest.param({"client": None}, id="client-unknown"),
            pytest.param({"client": ("", 0)}, id="empty-address"),
            pytest.param({"client": ("client.example", 50_000)}, id="host-name"),
            pytest.param({"client": ("192.0.2.1:50000", 0)}, id="address-with-port"),
        ],
    )
    async def test_a_request_without_a_valid_client_address_is_a_server_error(
        self, app: FastAPI, processed: list[str], connection: dict[str, Any]
    ) -> None:
        async def app_with_connection(
            scope: Scope, receive: Receive, send: Send
        ) -> None:
            scope_without_client = dict(scope)
            scope_without_client.pop("client", None)
            await app(scope_without_client | connection, receive, send)

        async with _client_at(app, _ADDRESS) as client:
            served = await client.post("/login", json={"username": "alice"})
        async with AsyncClient(
            base_url="http://testserver",
            transport=ASGITransport(
                app=app_with_connection, raise_app_exceptions=False
            ),
        ) as client:
            listed = await client.post("/login", json={"username": "alice"})
            unlisted = await client.get("/unlisted")

        assert served.status_code == HTTPStatus.OK
        for response in (listed, unlisted):
            assert response.status_code == HTTPStatus.INTERNAL_SERVER_ERROR
            assert response.json()["code"] == "INTERNAL_SERVER_ERROR"
        assert processed == ["POST /login"]


class TestRateLimitLogs:
    async def test_a_rejection_is_logged_as_a_warning_naming_the_limit(
        self, app: FastAPI, caplog: pytest.LogCaptureFixture
    ) -> None:
        with caplog.at_level(logging.DEBUG):
            async with _client_at(app, _ADDRESS) as client:
                for _ in range(_LOGIN_LIMIT.capacity):
                    await client.post("/login", json={"username": "alice"})
                await client.post("/login", json={"username": "alice"})

        warnings = [
            r.getMessage() for r in caplog.records if r.levelno == logging.WARNING
        ]
        assert len(warnings) == 1
        assert _LOGIN_LIMIT.name in warnings[0]

    async def test_a_rejection_by_the_general_limit_is_logged_as_a_warning_naming_it(
        self, app: FastAPI, caplog: pytest.LogCaptureFixture
    ) -> None:
        with caplog.at_level(logging.DEBUG):
            async with _client_at(app, _ADDRESS) as client:
                for _ in range(_GENERAL_CAPACITY):
                    await client.get("/unlisted")
                await client.get("/unlisted")

        warnings = [
            r.getMessage() for r in caplog.records if r.levelno == logging.WARNING
        ]
        assert len(warnings) == 1
        assert "general" in warnings[0]

    @pytest.mark.parametrize(
        ("address", "fragments"),
        [
            pytest.param("192.0.2.217", ["192.0.2", ".217"], id="ipv4"),
            pytest.param(
                "2001:db8:45e7:19a1::c0de", ["45e7", "19a1", "c0de"], id="ipv6"
            ),
        ],
    )
    async def test_the_client_address_is_never_logged(
        self,
        app: FastAPI,
        caplog: pytest.LogCaptureFixture,
        address: str,
        fragments: list[str],
    ) -> None:
        with caplog.at_level(logging.DEBUG):
            async with _client_at(app, address) as client:
                for _ in range(_LOGIN_LIMIT.capacity):
                    await client.post("/login", json={"username": "alice"})
                response = await client.post("/login", json={"username": "alice"})

        assert response.status_code == HTTPStatus.TOO_MANY_REQUESTS
        for fragment in fragments:
            assert fragment not in caplog.text

    async def test_an_unusable_client_address_is_not_logged_with_the_server_error(
        self, app: FastAPI, caplog: pytest.LogCaptureFixture
    ) -> None:
        with caplog.at_level(logging.DEBUG):
            async with _client_at(app, _ADDRESS) as client:
                served = await client.post("/login", json={"username": "alice"})
            async with _client_at(app, "192.0.2.217:4711") as client:
                response = await client.post("/login", json={"username": "alice"})

        assert served.status_code == HTTPStatus.OK
        assert response.status_code == HTTPStatus.INTERNAL_SERVER_ERROR
        assert "192.0.2.217" not in caplog.text


class TestApplicationLifespan:
    async def test_the_application_starts_and_stops_behind_the_middleware(
        self, app: FastAPI
    ) -> None:
        incoming = iter([{"type": "lifespan.startup"}, {"type": "lifespan.shutdown"}])
        sent: list[str] = []

        async def receive() -> Message:
            return next(incoming)

        async def send(message: Message) -> None:
            sent.append(message["type"])

        await app({"type": "lifespan", "asgi": {"version": "3.0"}}, receive, send)

        assert sent == ["lifespan.startup.complete", "lifespan.shutdown.complete"]
