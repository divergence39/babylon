"""HMAC-based keyed blind index for usernames (ADR-009)."""

import base64
import hashlib
import hmac

from babylon.auth.application.ports import IUsernameIndexer
from babylon.auth.domain.value_objects import UsernameHash, UsernameIndex


class HmacUsernameIndexer(IUsernameIndexer):
    """Computes the username index as HMAC-SHA256 under a server-side pepper.

    Without the pepper, a stored index cannot be matched against a dictionary of
    usernames, even though the lookup value it comes from is an unkeyed hash.
    """

    def __init__(self, pepper: bytes) -> None:
        """Initialize the indexer.

        Args:
            pepper: Secret HMAC key. Its strength is validated at the configuration
                boundary, not here.
        """
        self._pepper = pepper

    def compute_index(self, username_hash: UsernameHash) -> UsernameIndex:
        """Compute the blind index of a lookup value.

        Args:
            username_hash: Lookup value sent by the client.

        Returns:
            HMAC-SHA256 of the 32 decoded bytes of the lookup value, Base64 encoded.
        """
        lookup_bytes = base64.b64decode(username_hash.value, validate=True)
        digest = hmac.new(self._pepper, lookup_bytes, hashlib.sha256).digest()
        return UsernameIndex(base64.b64encode(digest).decode())
