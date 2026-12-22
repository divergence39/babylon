import base64
import hashlib

from babylon.auth.domain.value_objects import SessionTokenHash
from tests.unit.base64_cases import VALID_BASE64


class TestSessionTokenHash:
    def test_the_encoding_of_a_sha256_digest_is_accepted(self) -> None:
        encoded = base64.b64encode(hashlib.sha256(b"token").digest()).decode()

        assert SessionTokenHash(encoded).value == encoded

    def test_equal_hashes_can_key_the_same_dictionary_entry(self) -> None:
        sessions = {SessionTokenHash(VALID_BASE64): "session"}

        assert sessions[SessionTokenHash(VALID_BASE64)] == "session"
