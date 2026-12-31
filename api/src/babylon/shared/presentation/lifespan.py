"""Application lifespan management for the Babylon backend services."""

import time
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from babylon.shared.infrastructure.config import Settings
from babylon.shared.infrastructure.database.availability import BoundedCloseConnection
from babylon.shared.infrastructure.rate_limiter import RateLimiter


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None]:
    """Manage the lifespan of the FastAPI application."""
    settings = Settings()
    app.state.settings = settings
    app.state.rate_limiter = RateLimiter(time.monotonic_ns)

    # Bound parameters may hold credential hashes: keep them out of SQLAlchemy
    # exception messages, and therefore out of logs.
    engine = create_async_engine(
        str(settings.database_url.get_secret_value()),
        pool_pre_ping=True,
        echo=False,
        hide_parameters=True,
        connect_args={"connection_class": BoundedCloseConnection},
    )

    app.state.session_factory = async_sessionmaker(
        bind=engine, expire_on_commit=False, autoflush=False
    )
    try:
        yield
    finally:
        await engine.dispose()
