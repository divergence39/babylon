from typing import Any

import pytest

from babylon.main import app


@pytest.fixture
def schema() -> dict[str, Any]:
    return app.openapi()


class TestOpenApiSchema:
    def test_the_username_hash_is_described_the_same_way_in_every_request(
        self, schema: dict[str, Any]
    ) -> None:
        schemas = schema["components"]["schemas"]
        descriptions = {
            request: schemas[request]["properties"]["username_hash"]["description"]
            for request in (
                "LoginOptionsRequest",
                "LoginRequest",
                "RegisterUserRequest",
            )
        }

        assert len(set(descriptions.values())) == 1, descriptions
