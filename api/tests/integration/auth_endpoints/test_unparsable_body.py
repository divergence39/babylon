from http import HTTPStatus

import pytest
from httpx import AsyncClient

from .conftest import AuthenticatedUser


class TestUnparsableBody:
    """Every endpoint that takes a body refuses one that is not JSON the same way."""

    @pytest.mark.parametrize(
        ("method", "path"),
        [
            pytest.param("POST", "/auth/login-options", id="login-options"),
            pytest.param("POST", "/auth/login", id="login"),
            pytest.param("POST", "/users", id="registration"),
            pytest.param("PUT", "/users/me/credentials", id="rotation"),
        ],
    )
    async def test_a_body_that_is_not_json_is_a_validation_error(
        self,
        client: AsyncClient,
        authenticated_user: AuthenticatedUser,
        method: str,
        path: str,
    ) -> None:
        response = await client.request(
            method,
            path,
            content="{bad-json",
            headers={"Content-Type": "application/json", **authenticated_user.headers},
        )

        assert response.status_code == HTTPStatus.UNPROCESSABLE_CONTENT
        assert response.json()["code"] == "VALIDATION_ERROR"
