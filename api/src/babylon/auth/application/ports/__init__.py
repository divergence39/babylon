"""Application-level ports for the authentication domain."""

from babylon.auth.application.ports.fallback_salt_generator import (
    IFallbackSaltGenerator,
)

__all__ = ["IFallbackSaltGenerator"]
