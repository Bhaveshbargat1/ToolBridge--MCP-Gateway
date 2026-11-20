"""Security tests verifying no secret exposure in production web frontend and strict CORS."""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import patch
import pytest
from httpx import ASGITransport, AsyncClient

from toolbridge.api.app import create_app
from toolbridge.client.registry import ServerRegistry
from toolbridge.client.manager import MCPClientManager


@pytest.mark.security
@pytest.mark.asyncio
async def test_production_mode_does_not_inject_secrets_into_html() -> None:
    """Verify that when TOOLBRIDGE_ENVIRONMENT=production, no API keys or script tags are in HTML."""
    admin_key = "secure_admin_key_32_chars_long_prod_testing_123"
    oper_key = "secure_oper_key_32_chars_long_prod_testing_456"
    ro_key = "secure_ro_key_32_chars_long_prod_testing_789"

    with patch.dict(
        os.environ,
        {
            "TOOLBRIDGE_ENVIRONMENT": "production",
            "TOOLBRIDGE_ADMIN_KEY": admin_key,
            "TOOLBRIDGE_OPERATOR_KEY": oper_key,
            "TOOLBRIDGE_READONLY_KEY": ro_key,
        },
    ):
        registry = ServerRegistry()
        manager = MCPClientManager(registry=registry)
        app = create_app(registry=registry, client_manager=manager)
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            res = await client.get("/")
            assert res.status_code == 200
            html = res.text
            assert 'id="tb-env-keys"' not in html
            assert admin_key not in html
            assert oper_key not in html
            assert ro_key not in html


@pytest.mark.security
@pytest.mark.asyncio
async def test_render_mode_does_not_inject_secrets() -> None:
    """Verify that when RENDER=true, no secrets are injected into HTML."""
    secret = "secret_key_32_chars_long_for_render_production_test"
    with patch.dict(
        os.environ,
        {
            "RENDER": "true",
            "TOOLBRIDGE_ADMIN_KEY": secret,
        },
    ):
        registry = ServerRegistry()
        manager = MCPClientManager(registry=registry)
        app = create_app(registry=registry, client_manager=manager)
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            res = await client.get("/")
            assert res.status_code == 200
            assert secret not in res.text


@pytest.mark.security
def test_wildcard_cors_disables_credentials() -> None:
    """Verify that if wildcard CORS is used, allow_credentials is set to False."""
    with patch.dict(os.environ, {"TOOLBRIDGE_CORS_ORIGINS": "*"}):
        app = create_app()
        for middleware in app.user_middleware:
            if "CORSMiddleware" in str(middleware.cls):
                assert middleware.kwargs["allow_credentials"] is False
