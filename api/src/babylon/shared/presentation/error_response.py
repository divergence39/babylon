"""Standardized error response shared by all exception handlers."""

from fastapi.responses import JSONResponse


def error_response(status_code: int, code: str, detail: str) -> JSONResponse:
    """Create a standardized error response.

    Args:
        status_code: HTTP status code of the response.
        code: Stable, machine-readable error code.
        detail: Human-readable description of the error.

    Returns:
        A JSON response with the body ``{"code": ..., "detail": ...}``.
    """
    return JSONResponse(
        status_code=status_code,
        content={"code": code, "detail": detail},
    )
