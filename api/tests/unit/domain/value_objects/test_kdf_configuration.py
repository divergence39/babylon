from dataclasses import FrozenInstanceError

import pytest

from babylon.auth.domain.exceptions import KdfConfigurationValidationError
from babylon.auth.domain.value_objects import KdfConfiguration


class TestKdfConfiguration:
    @pytest.mark.parametrize(
        ("algorithm", "memory_kb", "iterations", "parallelism"),
        [
            ("argon2id", 65536, 3, 4),  # Standard OWASP recommended minimums
            ("argon2id", 131072, 4, 8),
            ("argon2id", 1_048_576, 10, 16),  # Maximums of the specification
        ],
    )
    def test_create_valid_configuration(
        self, algorithm: str, memory_kb: int, iterations: int, parallelism: int
    ) -> None:
        kdf = KdfConfiguration(
            algorithm=algorithm,
            memory_kb=memory_kb,
            iterations=iterations,
            parallelism=parallelism,
        )

        assert kdf.algorithm == algorithm
        assert kdf.memory_kb == memory_kb
        assert kdf.iterations == iterations
        assert kdf.parallelism == parallelism

    @pytest.mark.parametrize(
        ("algorithm", "memory_kb", "iterations", "parallelism"),
        [
            ("", 65536, 3, 4),  # Missing algorithm
            ("md5", 65536, 3, 4),  # Insecure/Unsupported algorithm
            ("argon2id", -1, 3, 4),  # Invalid memory
        ],
    )
    def test_cannot_create_invalid_configuration(
        self, algorithm: str, memory_kb: int, iterations: int, parallelism: int
    ) -> None:
        with pytest.raises(KdfConfigurationValidationError):
            KdfConfiguration(
                algorithm=algorithm,
                memory_kb=memory_kb,
                iterations=iterations,
                parallelism=parallelism,
            )

    @pytest.mark.parametrize(
        ("algorithm", "memory_kb", "iterations", "parallelism"),
        [
            ("argon2id", 8192, 1, 4),  # Memory and iterations too low (Unsafe)
            ("argon2id", 65536, 1, 4),  # Iterations too low
            ("argon2id", 10485760, 3, 4),  # Memory far too high
            ("argon2id", 1_048_577, 3, 4),  # Memory one above the maximum
            ("argon2id", 2_097_152, 3, 4),  # The former, laxer maximum
            ("argon2id", 65536, 11, 4),  # Iterations one above the maximum
            ("argon2id", 65536, 2000, 4),
            ("argon2id", 65536, 3, 0),
            ("argon2id", 65536, 3, 17),  # Parallelism one above the maximum
            ("argon2id", 65536, 3, 100),  # Parallelism far too high
        ],
    )
    def test_cannot_create_unsafe_configuration(
        self, algorithm: str, memory_kb: int, iterations: int, parallelism: int
    ) -> None:
        with pytest.raises(KdfConfigurationValidationError):
            KdfConfiguration(algorithm, memory_kb, iterations, parallelism)

    def test_configurations_must_be_immutable(self) -> None:
        # Validation only runs at construction: mutating a field would bypass it.
        configuration = KdfConfiguration("argon2id", 65536, 3, 4)

        with pytest.raises(FrozenInstanceError):
            configuration.memory_kb = 1
