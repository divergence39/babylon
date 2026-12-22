"""KDF parameter value object constrained to secure Argon2id settings."""

from dataclasses import dataclass
from typing import Final

from babylon.auth.domain.exceptions import KdfConfigurationValidationError

MIN_MEMORY_KB: Final[int] = 65_536
MAX_MEMORY_KB: Final[int] = 1_048_576
MIN_ITERATIONS: Final[int] = 3
MAX_ITERATIONS: Final[int] = 10
MIN_PARALLELISM: Final[int] = 1
MAX_PARALLELISM: Final[int] = 16
_SUPPORTED_ALGO: Final[str] = "argon2id"


def _is_integer(value: object) -> bool:
    # bool is a subclass of int, so it must be excluded explicitly.
    return isinstance(value, int) and not isinstance(value, bool)


@dataclass(frozen=True)
class KdfConfiguration:
    """Safe Argon2id work-factor configuration for password derivation.

    Attributes:
        algorithm (str): The hashing algorithm name. Must be ``argon2id``.
        memory_kb (int): The memory cost parameter in kibibytes.
        iterations (int): The time cost parameter as iteration count.
        parallelism (int): The degree of parallelism used by the KDF.
    """

    algorithm: str
    memory_kb: int
    iterations: int
    parallelism: int

    def __post_init__(self) -> None:
        if self.algorithm != _SUPPORTED_ALGO:
            raise KdfConfigurationValidationError(
                reason=f"Only '{_SUPPORTED_ALGO}' is supported.",
            )

        if not _is_integer(self.memory_kb):
            raise KdfConfigurationValidationError(
                reason="KDF memory must be an integer.",
            )

        if not (MIN_MEMORY_KB <= self.memory_kb <= MAX_MEMORY_KB):
            raise KdfConfigurationValidationError(
                reason=f"KDF memory must be between "
                f"{MIN_MEMORY_KB} and {MAX_MEMORY_KB} KiB.",
            )

        if not _is_integer(self.iterations):
            raise KdfConfigurationValidationError(
                reason="KDF iterations must be an integer.",
            )

        if not (MIN_ITERATIONS <= self.iterations <= MAX_ITERATIONS):
            raise KdfConfigurationValidationError(
                reason=f"KDF iterations must be between "
                f"{MIN_ITERATIONS} and {MAX_ITERATIONS}.",
            )

        if not _is_integer(self.parallelism):
            raise KdfConfigurationValidationError(
                reason="KDF parallelism must be an integer.",
            )

        if not (MIN_PARALLELISM <= self.parallelism <= MAX_PARALLELISM):
            raise KdfConfigurationValidationError(
                reason=f"KDF parallelism must be between "
                f"{MIN_PARALLELISM} and {MAX_PARALLELISM}.",
            )


# Single source of truth for the parameters clients should use at registration and
# for the anti-enumeration fallback: unknown users must get the same parameters
# that real users get, or the response reveals which accounts exist.
DEFAULT_KDF_CONFIGURATION: Final = KdfConfiguration(
    algorithm="argon2id",
    memory_kb=65_536,
    iterations=3,
    parallelism=4,
)
