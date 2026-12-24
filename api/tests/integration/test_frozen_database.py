"""A paused container keeps its sockets open without ever answering."""

import asyncio
from collections.abc import AsyncGenerator, Awaitable, Callable, Generator
from http import HTTPStatus
from typing import Any

import asyncpg
import pytest
from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from starlette.datastructures import State
from testcontainers.postgres import PostgresContainer

from babylon.auth.infrastructure.crypto.sha256_session_token_service import (
    Sha256SessionTokenService,
)
from babylon.auth.infrastructure.database.uow import SqlAlchemyUnitOfWork
from babylon.main import app
from babylon.shared.infrastructure.database import availability
from babylon.shared.infrastructure.database.exceptions import DatabaseUnavailableError
from tests.settings_environment import set_settings_environment

from .auth_endpoints.api_requests import (
    EVERY_ENDPOINT,
    UNKNOWN_USERNAME_HASH,
    bearer,
    post_login_options,
)
from .conftest import ALEMBIC_INI_PATH, postgres_container
from .factories import UserFactory

# Reached only by a wait without a limit.
_DEADLINE_SECONDS = 10
# The pool of the application opens at most 15 connections.
_MORE_REQUESTS_THAN_CONNECTIONS = 20


class _FreezableDatabase:
    def __init__(self, postgres: PostgresContainer) -> None:
        self.url = postgres.get_connection_url(driver="asyncpg")
        self._container = postgres.get_wrapped_container()
        self._limits = pytest.MonkeyPatch()

    def shorten_limits(self) -> None:
        self._limits.setattr(availability, "OPERATION_LIMIT_SECONDS", 0.5)
        self._limits.setattr(availability, "CLOSE_LIMIT_SECONDS", 0.2)

    def freeze(self) -> None:
        self._container.pause()
        # Only now, so that a slow setup cannot exceed them.
        self.shorten_limits()

    def resume(self) -> None:
        self._limits.undo()
        if self.is_frozen():
            self._container.unpause()

    def is_frozen(self) -> bool:
        self._container.reload()
        return bool(self._container.status == "paused")


@pytest.fixture(scope="module")
def dedicated_postgres() -> Generator[PostgresContainer]:
    with postgres_container() as postgres:
        alembic_config = Config(str(ALEMBIC_INI_PATH))
        alembic_config.set_main_option(
            "sqlalchemy.url", postgres.get_connection_url(driver="asyncpg")
        )
        command.upgrade(alembic_config, "head")
        yield postgres


@pytest.fixture
def database(dedicated_postgres: PostgresContainer) -> _FreezableDatabase:
    return _FreezableDatabase(dedicated_postgres)


@pytest.fixture
async def application(
    database: _FreezableDatabase, monkeypatch: pytest.MonkeyPatch
) -> AsyncGenerator[FastAPI]:
    set_settings_environment(monkeypatch, database_url=database.url)
    # The application is global: its state must not leak into other tests.
    monkeypatch.setattr(app, "state", State())
    async with app.router.lifespan_context(app):
        yield app
        # The shutdown closes the connections, which needs a database that answers.
        database.resume()


@pytest.fixture
async def client(application: FastAPI) -> AsyncGenerator[AsyncClient]:
    async with AsyncClient(
        transport=ASGITransport(app=application), base_url="http://testserver"
    ) as opened_client:
        yield opened_client


async def _within_deadline[Result](operation: Awaitable[Result]) -> Result:
    # Not asyncio.timeout: the cleanup of a cancelled operation could wait for the
    # frozen database as well.
    task = asyncio.ensure_future(operation)
    done, _ = await asyncio.wait({task}, timeout=_DEADLINE_SECONDS)
    assert done, f"still waiting for the database after {_DEADLINE_SECONDS} seconds"
    return task.result()


async def _open_a_pooled_connection(client: AsyncClient) -> None:
    response = await post_login_options(client, UNKNOWN_USERNAME_HASH)
    assert response.status_code == HTTPStatus.OK


def _connections_in_use(application: FastAPI) -> int:
    engine = application.state.session_factory.kw["bind"]
    return int(engine.pool.checkedout())


@pytest.mark.parametrize("has_pooled_connection", [True, False], ids=["pooled", "new"])
@pytest.mark.parametrize(("method", "path", "payload"), EVERY_ENDPOINT)
async def test_every_endpoint_reports_a_frozen_database_as_503(
    client: AsyncClient,
    database: _FreezableDatabase,
    method: str,
    path: str,
    payload: dict[str, Any] | None,
    has_pooled_connection: bool,
) -> None:
    if has_pooled_connection:
        await _open_a_pooled_connection(client)
    # Well-formed, so that the session lookup is reached and waits there.
    headers = bearer(Sha256SessionTokenService().generate_token().value)
    database.freeze()

    response = await _within_deadline(
        client.request(method, path, json=payload, headers=headers)
    )

    assert response.status_code == HTTPStatus.SERVICE_UNAVAILABLE
    assert response.json()["code"] == "DATABASE_UNAVAILABLE"


async def test_more_requests_than_connections_leave_the_pool_free(
    application: FastAPI, client: AsyncClient, database: _FreezableDatabase
) -> None:
    await _open_a_pooled_connection(client)
    database.freeze()

    responses = await _within_deadline(
        asyncio.gather(
            *(
                post_login_options(client, UNKNOWN_USERNAME_HASH)
                for _ in range(_MORE_REQUESTS_THAN_CONNECTIONS)
            )
        )
    )

    assert {response.status_code for response in responses} == {
        HTTPStatus.SERVICE_UNAVAILABLE
    }
    assert _connections_in_use(application) == 0


async def test_the_api_recovers_once_the_database_answers_again(
    client: AsyncClient, database: _FreezableDatabase
) -> None:
    await _open_a_pooled_connection(client)
    database.freeze()
    response = await _within_deadline(post_login_options(client, UNKNOWN_USERNAME_HASH))
    assert response.status_code == HTTPStatus.SERVICE_UNAVAILABLE

    database.resume()
    response = await _within_deadline(post_login_options(client, UNKNOWN_USERNAME_HASH))

    assert response.status_code == HTTPStatus.OK


async def _find_a_user(uow: SqlAlchemyUnitOfWork) -> None:
    await uow.users.find_by_username_index(UserFactory.build().username_index)


async def _commit(uow: SqlAlchemyUnitOfWork) -> None:
    await uow.commit()


async def _leave_without_commit(_uow: SqlAlchemyUnitOfWork) -> None:
    """Leaving the unit of work rolls the transaction back."""


@pytest.mark.parametrize(
    "operate", [_find_a_user, _commit, _leave_without_commit], ids=lambda f: f.__name__
)
async def test_a_freeze_during_a_transaction_is_reported_and_frees_the_connection(
    application: FastAPI,
    database: _FreezableDatabase,
    operate: Callable[[SqlAlchemyUnitOfWork], Awaitable[None]],
) -> None:
    async def freeze_during_a_transaction() -> None:
        async with SqlAlchemyUnitOfWork(application.state.session_factory) as uow:
            # The driver opens its transaction with the first statement only.
            await _find_a_user(uow)
            database.freeze()
            await operate(uow)

    with pytest.raises(DatabaseUnavailableError):
        await _within_deadline(freeze_during_a_transaction())

    assert _connections_in_use(application) == 0


async def test_a_freeze_while_a_pooled_connection_is_checked_is_reported_as_503(
    application: FastAPI,
    client: AsyncClient,
    database: _FreezableDatabase,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The rollback of the interrupted check waits for the database in its turn."""
    await _open_a_pooled_connection(client)
    fetch_row = asyncpg.Connection.fetchrow

    async def freeze_then_fetch_row(
        connection: asyncpg.Connection, query: str, *args: Any, **options: Any
    ) -> Any:
        database.freeze()
        return await fetch_row(connection, query, *args, **options)

    # Only the check calls it, once its transaction is open.
    monkeypatch.setattr(asyncpg.Connection, "fetchrow", freeze_then_fetch_row)
    # An operation reads the limits when it starts, before the freeze.
    database.shorten_limits()

    response = await _within_deadline(post_login_options(client, UNKNOWN_USERNAME_HASH))

    assert database.is_frozen()
    assert response.status_code == HTTPStatus.SERVICE_UNAVAILABLE
    assert _connections_in_use(application) == 0
