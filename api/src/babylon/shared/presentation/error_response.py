"""Standardized error response shared by all exception handlers."""

from collections.abc import Mapping
from typing import Annotated

from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field


class ErrorResponse(BaseModel):
    """Body of every error of the API."""

    code: Annotated[str, Field(description="Stable, machine-readable error code")]
    detail: Annotated[str, Field(description="Human-readable description of the error")]


def error_response(
    status_code: int,
    body: ErrorResponse,
    headers: Mapping[str, str] | None = None,
) -> JSONResponse:
    """Create a standardized error response.

    Args:
        status_code: HTTP status code of the response.
        body: Code and description of the error.
        headers: Extra HTTP headers of the response, if the status requires any.

    Returns:
        A JSON response with the given body.
    """
    return JSONResponse(
        status_code=status_code,
        content=body.model_dump(),
        headers=headers,
    )
