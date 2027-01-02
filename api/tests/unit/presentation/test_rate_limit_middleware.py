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
        limits={("POST", "/login"): _LOGIN_LIMIT},
    )
    app.state.rate_limiter = RateLimiter(clock)

    @app.post("/login")
    def log_in(_credentials: _Credentials) -> None:
        processed.append("POST /login")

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
    async def test_requests_within_the_limit_are_served(
        self, app: FastAPI, processed: list[str]
    ) -> None:
        async with _client_at(app, _ADDRESS) as client:
            responses = [
                await client.post("/login", json={"username": "alice"})
                for _ in range(_LOGIN_LIMIT.capacity)
            ]

        assert [response.status_code for response in responses] == (
            [HTTPStatus.OK] * _LOGIN_LIMIT.capacity
        )
        assert processed == ["POST /login"] * _LOGIN_LIMIT.capacity

    async def test_a_request_over_its_limit_answers_429_with_the_wait(
        self, app: FastAPI
    ) -> None:
        async with _client_at(app, _ADDRESS) as client:
            for _ in range(_LOGIN_LIMIT.capacity):
                await client.post("/login", json={"username": "alice"})

            response = await client.post("/login", json={"username": "alice"})

        assert response.status_code == HTTPStatus.TOO_MANY_REQUESTS
        assert response.json() == _TOO_MANY_REQUESTS_BODY
        assert response.headers["Content-Type"] == "application/json"
        assert response.headers["Retry-After"] == "60"

    async def test_a_client_that_waits_for_the_retry_after_is_served_again(
        self, app: FastAPI, clock: FakeMonotonicClock
    ) -> None:
        async with _client_at(app, _ADDRESS) as client:
            for _ in range(_LOGIN_LIMIT.capacity):
                await client.post("/login", json={"username": "alice"})
            rejected = await client.post("/login", json={"username": "alice"})

            clock.advance(seconds=int(rejected.headers["Retry-After"]))
            response = await client.post("/login", json={"username": "alice"})

        assert rejected.status_code == HTTPStatus.TOO_MANY_REQUESTS
        assert response.status_code == HTTPStatus.OK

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


class TestLimitOfARequest:
    @pytest.mark.parametrize(
        "variant",
        ["/log%69n", "/login?attempt=4"],
        ids=["percent-encoded", "query-string"],
    )
    async def test_another_spelling_of_the_path_does_not_escape_the_limit(
        self, app: FastAPI, variant: str
    ) -> None:
        async with _client_at(app, _ADDRESS) as client:
            for _ in range(_LOGIN_LIMIT.capacity):
                await client.post("/login", json={"username": "alice"})

            response = await client.post(variant, json={"username": "alice"})

        assert response.status_code == HTTPStatus.TOO_MANY_REQUESTS

    async def test_all_unlisted_requests_share_the_general_allowance(
        self, app: FastAPI
    ) -> None:
        async with _client_at(app, _ADDRESS) as client:
            for attempt in range(_GENERAL_CAPACITY // 3):
                await client.get("/unlisted")
                await client.get(f"/unknown-{attempt}")
                await client.delete("/login")

            response = await client.get("/never-requested")

        assert response.status_code == HTTPStatus.TOO_MANY_REQUESTS


class TestClientIdentity:
    @pytest.mark.parametrize(
        ("first", "second"),
        [
            pytest.param("192.0.2.1", "192.0.2.2", id="ipv4-last-byte"),
            pytest.param("2001:db8::1", "2001:db8:0:1::1", id="ipv6-64th-bit"),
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

    async def test_a_new_connection_does_not_give_a_new_allowance(
        self, app: FastAPI
    ) -> None:
        async with _client_at(app, _ADDRESS, port=50_000) as client:
            for _ in range(_LOGIN_LIMIT.capacity):
                await client.post("/login", json={"username": "alice"})

        async with _client_at(app, _ADDRESS, port=50_001) as client:
            response = await client.post("/login", json={"username": "alice"})

        assert response.status_code == HTTPStatus.TOO_MANY_REQUESTS

    async def test_ipv6_addresses_of_the_same_64_bit_network_share_an_allowance(
        self, app: FastAPI
    ) -> None:
        async with _client_at(app, "2001:db8::1", port=50_000) as client:
            for _ in range(_LOGIN_LIMIT.capacity):
                await client.post("/login", json={"username": "alice"})

        async with _client_at(app, "2001:db8::8000:0:0:1", port=50_001) as client:
            response = await client.post("/login", json={"username": "alice"})

        assert response.status_code == HTTPStatus.TOO_MANY_REQUESTS

    @pytest.mark.parametrize(
        "connection",
        [
            pytest.param({"client": None}, id="client-unknown"),
            pytest.param({"client": ("192.0.2.1:50000", 0)}, id="address-with-port"),
        ],
    )
    async def test_a_request_whose_client_cannot_be_identified_is_never_served(
        self, app: FastAPI, processed: list[str], connection: dict[str, Any]
    ) -> None:
        async def app_with_connection(
            scope: Scope, receive: Receive, send: Send
        ) -> None:
            await app(dict(scope) | connection, receive, send)

        async with AsyncClient(
            base_url="http://testserver",
            transport=ASGITransport(
                app=app_with_connection, raise_app_exceptions=False
            ),
        ) as client:
            response = await client.post("/login", json={"username": "alice"})

        assert response.status_code == HTTPStatus.INTERNAL_SERVER_ERROR
        assert processed == []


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

    async def test_the_client_address_is_never_logged(
        self, app: FastAPI, caplog: pytest.LogCaptureFixture
    ) -> None:
        with caplog.at_level(logging.DEBUG):
            async with _client_at(app, "192.0.2.217") as client:
                for _ in range(_LOGIN_LIMIT.capacity):
                    await client.post("/login", json={"username": "alice"})
                response = await client.post("/login", json={"username": "alice"})

        assert response.status_code == HTTPStatus.TOO_MANY_REQUESTS
        assert "192.0.2" not in caplog.text
        assert ".217" not in caplog.text

    async def test_an_unusable_client_address_is_not_logged_with_the_server_error(
        self, app: FastAPI, caplog: pytest.LogCaptureFixture
    ) -> None:
        with caplog.at_level(logging.DEBUG):
            async with _client_at(app, "192.0.2.217:4711") as client:
                response = await client.post("/login", json={"username": "alice"})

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
