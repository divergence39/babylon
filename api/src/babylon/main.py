"""FastAPI application entrypoint for Babylon backend services."""

from fastapi import FastAPI

from babylon.auth.presentation.error_details import AUTH_ERROR_DETAILS
from babylon.auth.presentation.rate_limits import AUTH_RATE_LIMITS
from babylon.auth.presentation.router import router as auth_router
from babylon.shared.presentation.error_documentation import COMMON_ERROR_RESPONSES
from babylon.shared.presentation.exception_handlers import register_exception_handlers
from babylon.shared.presentation.lifespan import lifespan
from babylon.shared.presentation.rate_limit_middleware import RateLimitMiddleware

app = FastAPI(
    title="Babylon Backend Services",
    version="1.0.0",
    lifespan=lifespan,
    responses=COMMON_ERROR_RESPONSES,
)
register_exception_handlers(app, error_details=AUTH_ERROR_DETAILS)
app.add_middleware(RateLimitMiddleware, limits=AUTH_RATE_LIMITS)
app.include_router(auth_router)
