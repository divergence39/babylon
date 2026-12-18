"""Standardized error response shared by all exception handlers."""

from collections.abc import Mapping

from fastapi.responses import JSONResponse


def error_response(
    status_code: int,
    code: str,
    detail: str,
    headers: Mapping[str, str] | None = None,
) -> JSONResponse:
    """Create a standardized error response.

    Args:
        status_code: HTTP status code of the response.
        code: Stable, machine-readable error code.
        detail: Human-readable description of the error.
        headers: Extra HTTP headers of the response, if the status requires any.

    Returns:
        A JSON response with the body ``{"code": ..., "detail": ...}``.
    """
    return JSONResponse(
        status_code=status_code,
        content={"code": code, "detail": detail},
        headers=headers,
    )
