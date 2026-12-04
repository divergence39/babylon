"""Application lifespan management for the Babylon backend services."""

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from babylon.shared.infrastructure.config import Settings


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None]:
    """Manage the lifespan of the FastAPI application."""
    settings = Settings()

    engine = create_async_engine(
        str(settings.database_url), pool_pre_ping=True, echo=False
    )

    app.state.session_factory = async_sessionmaker(
        bind=engine, expire_on_commit=False, autoflush=False
    )
    yield

    await engine.dispose()
