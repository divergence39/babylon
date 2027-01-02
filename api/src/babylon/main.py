"""FastAPI application entrypoint for Babylon backend services."""

from fastapi import FastAPI
from granian.utils.proxies import wrap_asgi_with_proxy_headers
from starlette.types import ASGIApp

from babylon.auth.presentation.error_details import AUTH_ERROR_DETAILS
from babylon.auth.presentation.rate_limits import AUTH_RATE_LIMITS
from babylon.auth.presentation.router import router as auth_router
from babylon.shared.infrastructure.config import Settings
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


def create_app_behind_proxy() -> ASGIApp:
    """Return the application that the server runs behind the reverse proxy."""
    # A factory: reading the settings on import would require the environment.
    trusted_network = str(Settings().trusted_proxy_network)
    behind_proxy: ASGIApp = wrap_asgi_with_proxy_headers(
        app, trusted_hosts=trusted_network
    )
    return behind_proxy
