from dataclasses import FrozenInstanceError

import pytest

from babylon.auth.domain.exceptions import ServerAuthHashValidationError
from babylon.auth.domain.value_objects import ServerAuthHash
from babylon.auth.domain.value_objects.server_auth_hash import (
    MAX_SERVER_AUTH_HASH_LENGTH,
)

_ARABIC_INDIC_ZERO = chr(0x0660)
_FULLWIDTH_ZERO = chr(0xFF10)


class TestServerAuthHash:
    @pytest.mark.parametrize(
        "valid_blob",
        [
            # Standard Argon2 output
            "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$c29tZWhhc2g",
            "$argon2id$v=19$m=131072,t=4,p=4$YW5vdGhlcnNhbHQ$YW5vdGhlcmhhc2g",
        ],
    )
    def test_create_valid_auth_hash(self, valid_blob: str) -> None:
        blob = ServerAuthHash(valid_blob)

        assert blob.value == valid_blob

    @pytest.mark.parametrize(
        "invalid_blob",
        [
            "",  # Empty
            "just_a_random_string",
            "$pbkdf2$iterations=1000$salt$hash",  # Wrong algorithm format
            "$argon2id$v=19$m=65536$missing_parameters",
        ],
    )
    def test_rejects_values_that_are_not_an_argon2id_phc_string(
        self, invalid_blob: str
    ) -> None:
        with pytest.raises(ServerAuthHashValidationError):
            ServerAuthHash(invalid_blob)

    def test_server_auth_hashes_must_be_immutable(self) -> None:
        # Validation only runs at construction: mutating the value would bypass it.
        server_auth_hash = ServerAuthHash(_phc(65_536, 3, 4))

        with pytest.raises(FrozenInstanceError):
            server_auth_hash.value = "not-a-phc-string"

    @pytest.mark.parametrize(
        ("memory", "iterations", "parallelism"),
        [
            (16_384, 1, 1),  # every parameter at its lower bound
            (262_144, 10, 16),  # every parameter at its upper bound
        ],
    )
    def test_accepts_cost_parameters_on_the_bounds(
        self, memory: int, iterations: int, parallelism: int
    ) -> None:
        blob = _phc(memory, iterations, parallelism)

        assert ServerAuthHash(blob).value == blob

    @pytest.mark.parametrize(
        ("memory", "iterations", "parallelism"),
        [
            (16_383, 3, 4),  # memory below the minimum
            (262_145, 3, 4),  # memory above the maximum
            (65_536, 0, 4),  # time cost below the minimum
            (65_536, 11, 4),  # time cost above the maximum
            (65_536, 3, 0),  # parallelism below the minimum
            (65_536, 3, 17),  # parallelism above the maximum
        ],
    )
    def test_rejects_cost_parameters_outside_the_bounds(
        self, memory: int, iterations: int, parallelism: int
    ) -> None:
        with pytest.raises(ServerAuthHashValidationError):
            ServerAuthHash(_phc(memory, iterations, parallelism))

    @pytest.mark.parametrize("digit_zero", [_ARABIC_INDIC_ZERO, _FULLWIDTH_ZERO])
    @pytest.mark.parametrize("parameter", ["m", "t", "p"])
    def test_rejects_non_ascii_digits(self, parameter: str, digit_zero: str) -> None:
        # int() converts these digits to the very same values as their ASCII
        # counterparts, so only the format check can reject them.
        parameters = {"m": "65536", "t": "3", "p": "4"}
        parameters[parameter] = _to_script(parameters[parameter], digit_zero)
        blob = (
            f"$argon2id$v=19$m={parameters['m']},t={parameters['t']},"
            f"p={parameters['p']}$c29tZXNhbHQ$YQ"
        )

        with pytest.raises(ServerAuthHashValidationError):
            ServerAuthHash(blob)

    def test_accepts_a_hash_of_the_maximum_length(self) -> None:
        prefix = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$"
        longest_hash = prefix + "A" * (MAX_SERVER_AUTH_HASH_LENGTH - len(prefix))

        assert ServerAuthHash(longest_hash).value == longest_hash

    def test_rejects_an_oversized_hash(self) -> None:
        prefix = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$"
        oversized_hash = prefix + "A" * (MAX_SERVER_AUTH_HASH_LENGTH - len(prefix) + 1)

        with pytest.raises(ServerAuthHashValidationError):
            ServerAuthHash(oversized_hash)

    def test_a_5000_digit_cost_fails_as_a_domain_error(self) -> None:
        # Python refuses to convert integers longer than 4300 digits with a
        # ValueError, which must not escape as a non-domain error.
        oversized_memory = "9" * 5_000
        blob = f"$argon2id$v=19$m={oversized_memory},t=3,p=4$c29tZXNhbHQ$YQ"

        with pytest.raises(ServerAuthHashValidationError):
            ServerAuthHash(blob)

    @pytest.mark.parametrize(
        ("parameter", "padded_value"),
        [("m", "065536"), ("t", "03"), ("p", "04")],
    )
    def test_rejects_a_cost_with_leading_zeros(
        self, parameter: str, padded_value: str
    ) -> None:
        # Numerically in range, but a second spelling of the same cost: only
        # the canonical decimal form is accepted.
        parameters = {"m": "65536", "t": "3", "p": "4"}
        parameters[parameter] = padded_value
        blob = (
            f"$argon2id$v=19$m={parameters['m']},t={parameters['t']},"
            f"p={parameters['p']}$c29tZXNhbHQ$YQ"
        )

        with pytest.raises(ServerAuthHashValidationError):
            ServerAuthHash(blob)


def _phc(memory: int, iterations: int, parallelism: int) -> str:
    return f"$argon2id$v=19$m={memory},t={iterations},p={parallelism}$c29tZXNhbHQ$YQ"


def _to_script(ascii_digits: str, digit_zero: str) -> str:
    """Rewrite ASCII digits with the digits of another Unicode decimal script."""
    return "".join(chr(ord(digit_zero) + int(digit)) for digit in ascii_digits)
