"""Rate limiting of every HTTP request, per client address."""

import ipaddress
import logging
from collections.abc import Mapping
from typing import Final

from fastapi import status
from starlette.types import ASGIApp, Receive, Scope, Send

from babylon.shared.infrastructure.rate_limiter import RateLimit, RateLimiter
from babylon.shared.presentation.error_response import (
    ErrorResponse,
    error_response,
)

logger = logging.getLogger(__name__)

GENERAL_RATE_LIMIT: Final = RateLimit(name="general", capacity=60, seconds_per_token=1)
TOO_MANY_REQUESTS_BODY: Final = ErrorResponse(
    code="TOO_MANY_REQUESTS", detail="Too many requests. Try again later."
)
_IPV6_CLIENT_PREFIX_LENGTH: Final = 64


class InvalidClientAddressError(Exception):
    """Raised when a request has no client address that can be rate limited."""

    def __init__(self) -> None:
        """Create the error, whose message never quotes the address."""
        super().__init__("The request has no valid client IP address.")


class RateLimitMiddleware:
    """Rejects the HTTP requests of a client that is over its limit."""

    def __init__(
        self, app: ASGIApp, limits: Mapping[tuple[str, str], RateLimit]
    ) -> None:
        """Wrap an application with rate limits.

        The allowances are counted by the `RateLimiter` found in
        `app.state.rate_limiter`.

        Args:
            app: The application that serves the allowed requests.
            limits: The limit of each request, keyed by method and path. A
                request without an entry falls under a general limit.
        """
        self._app = app
        self._limits = limits

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Serve a request, or reject it if the client is over its limit.

        Args:
            scope: ASGI connection scope.
            receive: ASGI channel of the incoming messages.
            send: ASGI channel of the outgoing messages.

        Raises:
            InvalidClientAddressError: If the address of an HTTP request is
                missing or is not an IP address.
        """
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        limit = self._limits.get((scope["method"], scope["path"]), GENERAL_RATE_LIMIT)
        # Read here because the lifespan creates it after the middleware is built.
        rate_limiter: RateLimiter = scope["app"].state.rate_limiter
        retry_after = rate_limiter.take_token(limit, _identify_client(scope))
        if retry_after == 0:
            await self._app(scope, receive, send)
            return

        logger.warning("Request rejected by the %s rate limit", limit.name)
        # Sent from here: the exception handlers of the API sit further in.
        response = error_response(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            body=TOO_MANY_REQUESTS_BODY,
            headers={"Retry-After": str(retry_after)},
        )
        await response(scope, receive, send)


def _identify_client(scope: Scope) -> str:
    client = scope.get("client")
    if client is None:
        raise InvalidClientAddressError
    try:
        address = ipaddress.ip_address(client[0])
    except ValueError:
        # The cause is dropped because its message quotes the address.
        raise InvalidClientAddressError from None
    if isinstance(address, ipaddress.IPv4Address):
        return str(address)
    # A single host usually holds a whole /64, so it could rotate within it.
    network = ipaddress.IPv6Network(
        (int(address), _IPV6_CLIENT_PREFIX_LENGTH), strict=False
    )
    return str(network)
