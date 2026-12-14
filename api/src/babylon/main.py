"""FastAPI application entrypoint for Babylon backend services."""

from fastapi import FastAPI

from babylon.auth.presentation.exception_handlers import (
    register_auth_exception_handlers,
)
from babylon.auth.presentation.router import router as auth_router
from babylon.shared.presentation.exception_handlers import (
    register_shared_exception_handlers,
)
from babylon.shared.presentation.lifespan import lifespan

app = FastAPI(title="Babylon Backend Services", version="1.0.0", lifespan=lifespan)
register_shared_exception_handlers(app)
register_auth_exception_handlers(app)
app.include_router(auth_router)
