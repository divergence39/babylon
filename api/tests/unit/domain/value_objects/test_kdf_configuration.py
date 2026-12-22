"""The bounds and the defaults are written out here on purpose.

They come from section 4.2 of docs/cryptographic-specification.md: importing the
constants of the module under test would compare them with themselves.
"""

from typing import cast

import pytest

from babylon.auth.domain.exceptions import KdfConfigurationValidationError
from babylon.auth.domain.value_objects import (
    DEFAULT_KDF_CONFIGURATION,
    KdfConfiguration,
)


class TestKdfConfiguration:
    @pytest.mark.parametrize(
        ("memory_kb", "iterations", "parallelism"),
        [
            pytest.param(65_536, 3, 1, id="minimums"),
            pytest.param(65_536, 3, 4, id="defaults"),
            pytest.param(131_072, 4, 8, id="between-the-bounds"),
            pytest.param(1_048_576, 10, 16, id="maximums"),
        ],
    )
    def test_a_configuration_within_the_bounds_is_accepted(
        self, memory_kb: int, iterations: int, parallelism: int
    ) -> None:
        kdf = KdfConfiguration(
            algorithm="argon2id",
            memory_kb=memory_kb,
            iterations=iterations,
            parallelism=parallelism,
        )

        assert kdf.algorithm == "argon2id"
        assert kdf.memory_kb == memory_kb
        assert kdf.iterations == iterations
        assert kdf.parallelism == parallelism

    @pytest.mark.parametrize(
        ("memory_kb", "iterations", "parallelism", "refused_parameter"),
        [
            pytest.param(65_535, 3, 4, "KDF memory", id="memory-below-minimum"),
            pytest.param(1_048_577, 3, 4, "KDF memory", id="memory-above-maximum"),
            pytest.param(65_536, 2, 4, "KDF iterations", id="iterations-below-minimum"),
            # RFC 9106 recommends a single pass, but only with 2 GiB of memory.
            pytest.param(65_536, 1, 4, "KDF iterations", id="iterations-single-pass"),
            pytest.param(
                65_536, 11, 4, "KDF iterations", id="iterations-above-maximum"
            ),
            pytest.param(
                65_536, 3, 0, "KDF parallelism", id="parallelism-below-minimum"
            ),
            pytest.param(
                65_536, 3, 17, "KDF parallelism", id="parallelism-above-maximum"
            ),
        ],
    )
    def test_a_parameter_outside_its_bounds_is_rejected(
        self, memory_kb: int, iterations: int, parallelism: int, refused_parameter: str
    ) -> None:
        with pytest.raises(
            KdfConfigurationValidationError,
            match=f"{refused_parameter} must be between",
        ):
            KdfConfiguration("argon2id", memory_kb, iterations, parallelism)

    @pytest.mark.parametrize(
        "algorithm",
        [
            pytest.param("", id="empty"),
            pytest.param("md5", id="insecure"),
            pytest.param("argon2i", id="another-argon2-variant"),
            pytest.param("Argon2id", id="another-case"),
            pytest.param("argon2id ", id="trailing-space"),
        ],
    )
    def test_an_algorithm_other_than_argon2id_is_rejected(self, algorithm: str) -> None:
        with pytest.raises(
            KdfConfigurationValidationError, match="Only 'argon2id' is supported"
        ):
            KdfConfiguration(algorithm, 65_536, 3, 4)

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


class TestDefaultKdfConfiguration:
    def test_the_defaults_are_those_of_the_specification(self) -> None:
        """Unknown users get the defaults: with any other value they would stand
        out from the registered users, whose clients follow the specification.
        """
        expected = KdfConfiguration("argon2id", 65_536, 3, 4)

        assert expected == DEFAULT_KDF_CONFIGURATION
