from typing import cast

import pytest

from babylon.auth.domain.exceptions import KdfConfigurationValidationError
from babylon.auth.domain.value_objects import KdfConfiguration


class TestKdfConfiguration:
    @pytest.mark.parametrize(
        ("algorithm", "memory_kb", "iterations", "parallelism"),
        [
            ("argon2id", 65536, 3, 4),  # Defaults of the specification
            ("argon2id", 131072, 4, 8),
            ("argon2id", 1_048_576, 10, 16),  # Maximums of the specification
        ],
    )
    def test_a_configuration_within_the_bounds_is_accepted(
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
    def test_an_invalid_configuration_is_rejected(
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
    def test_a_configuration_outside_the_bounds_is_rejected(
        self, algorithm: str, memory_kb: int, iterations: int, parallelism: int
    ) -> None:
        with pytest.raises(KdfConfigurationValidationError):
            KdfConfiguration(algorithm, memory_kb, iterations, parallelism)

    @pytest.mark.parametrize(
        ("memory_kb", "iterations", "parallelism", "refused_parameter"),
        [
            pytest.param(True, 3, 4, "KDF memory", id="memory-bool"),
            pytest.param(65_536.5, 3, 4, "KDF memory", id="memory-fractional-float"),
            pytest.param(65_536.0, 3, 4, "KDF memory", id="memory-whole-float"),
            pytest.param("65536", 3, 4, "KDF memory", id="memory-str"),
            pytest.param(65_536, True, 4, "KDF iterations", id="iterations-bool"),
            pytest.param(
                65_536, 3.5, 4, "KDF iterations", id="iterations-fractional-float"
            ),
            pytest.param(65_536, 3.0, 4, "KDF iterations", id="iterations-whole-float"),
            pytest.param(65_536, "3", 4, "KDF iterations", id="iterations-str"),
            pytest.param(65_536, 3, True, "KDF parallelism", id="parallelism-bool"),
            pytest.param(
                65_536, 3, 4.5, "KDF parallelism", id="parallelism-fractional-float"
            ),
            pytest.param(
                65_536, 3, 4.0, "KDF parallelism", id="parallelism-whole-float"
            ),
            pytest.param(65_536, 3, "4", "KDF parallelism", id="parallelism-str"),
        ],
    )
    def test_a_parameter_that_is_not_an_integer_is_rejected(
        self,
        memory_kb: object,
        iterations: object,
        parallelism: object,
        refused_parameter: str,
    ) -> None:
        # Bounds checks only compare: without a type check, bool and float values
        # that fall within the bounds would be accepted.
        with pytest.raises(
            KdfConfigurationValidationError,
            match=f"{refused_parameter} must be an integer",
        ):
            KdfConfiguration(
                "argon2id",
                cast(int, memory_kb),
                cast(int, iterations),
                cast(int, parallelism),
            )
