"""Client-facing descriptions of the errors of the authentication context."""

from collections.abc import Mapping
from typing import Final

# Keyed by error code. The text lives here, not in the domain: it is a concern of
# the API, and it never carries identifiers or submitted values.
AUTH_ERROR_DETAILS: Final[Mapping[str, str]] = {
    "INVALID_CREDENTIALS": "Invalid authentication credentials provided.",
    "INVALID_SESSION": "Authentication required or session expired.",
    "USER_NOT_FOUND": "Requested user was not found.",
    "USER_ALREADY_EXISTS": "User with given username already exists.",
    "USER_CONCURRENT_MODIFICATION": (
        "User was modified concurrently. Reload and retry the operation."
    ),
}
