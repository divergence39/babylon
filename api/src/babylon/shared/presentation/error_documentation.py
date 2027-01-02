"""Documentation of the error responses in the OpenAPI schema."""

from collections.abc import Mapping
from typing import Any, Final

from fastapi import status

from babylon.shared.domain.exceptions import DomainError, DomainValidationError
from babylon.shared.presentation.error_response import ErrorResponse
from babylon.shared.presentation.exception_handlers import (
    DATABASE_UNAVAILABLE_BODY,
    HTTP_ERROR_BODIES,
    INTERNAL_SERVER_ERROR_BODY,
    STATUS_CODE_BY_ROOT,
)
from babylon.shared.presentation.rate_limit_middleware import TOO_MANY_REQUESTS_BODY


def _documented_response(*bodies: ErrorResponse) -> dict[str, Any]:
    examples = {body.code: {"value": body.model_dump()} for body in bodies}
    return {
        "model": ErrorResponse,
        "content": {"application/json": {"examples": examples}},
    }


_RETRY_AFTER_HEADER: Final = {
    "description": "Seconds to wait before repeating the request.",
    "schema": {"type": "integer"},
}

# The errors any operation can answer.
COMMON_ERROR_RESPONSES: Final[dict[int | str, dict[str, Any]]] = {
    status.HTTP_429_TOO_MANY_REQUESTS: {
        **_documented_response(TOO_MANY_REQUESTS_BODY),
        "headers": {"Retry-After": _RETRY_AFTER_HEADER},
    },
    status.HTTP_500_INTERNAL_SERVER_ERROR: _documented_response(
        INTERNAL_SERVER_ERROR_BODY
    ),
    status.HTTP_503_SERVICE_UNAVAILABLE: _documented_response(
        DATABASE_UNAVAILABLE_BODY
    ),
}

# The errors of an operation that takes a request body. The detail of a validation
# error depends on the request, so the one of its example is only illustrative.
REQUEST_BODY_ERROR_RESPONSES: Final[dict[int | str, dict[str, Any]]] = {
    status.HTTP_400_BAD_REQUEST: _documented_response(
        HTTP_ERROR_BODIES[status.HTTP_400_BAD_REQUEST]
    ),
    status.HTTP_422_UNPROCESSABLE_CONTENT: _documented_response(
        ErrorResponse(
            code=DomainValidationError.code, detail="body.field_name: Field required"
        )
    ),
}


def domain_error_responses(
    error_details: Mapping[str, str], *errors: type[DomainError]
) -> dict[int | str, dict[str, Any]]:
    """Document the domain errors an operation can answer.

    Args:
        error_details: The client-facing description of each error, keyed by
            error code.
        *errors: The domain errors, each with a static detail.

    Returns:
        The ``responses`` of the operation, one for each status of the errors.
    """
    responses: dict[int | str, dict[str, Any]] = {}
    for root, status_code in STATUS_CODE_BY_ROOT.items():
        bodies = [
            ErrorResponse(code=error.code, detail=error_details[error.code])
            for error in errors
            if issubclass(error, root)
        ]
        if bodies:
            responses[status_code] = _documented_response(*bodies)
    return responses
