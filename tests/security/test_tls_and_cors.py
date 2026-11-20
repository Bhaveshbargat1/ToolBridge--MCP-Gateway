"""Security tests for ToolBridge TLS termination and CORS origin configuration."""

from __future__ import annotations

import os
from unittest.mock import patch

import pytest

from toolbridge.api.app import create_app, main


def test_toolbridge_cors_configuration() -> None:
    """Verify ToolBridge server limits CORS origins according to environment configuration."""
    with patch.dict(
        os.environ,
        {"TOOLBRIDGE_CORS_ORIGINS": "https://dashboard.example.com,https://api.internal.org"},
    ):
        app = create_app()
        cors_found = False
        for middleware in app.user_middleware:
            if "CORSMiddleware" in str(middleware.cls):
                cors_found = True
                assert "https://dashboard.example.com" in middleware.kwargs["allow_origins"]
                assert "https://api.internal.org" in middleware.kwargs["allow_origins"]
                assert "*" not in middleware.kwargs["allow_origins"]
        assert cors_found, "CORSMiddleware should be installed in ToolBridge FastAPI app"


def test_toolbridge_tls_configuration_in_main() -> None:
    """Verify main() forwards TLS keyfile and certfile to uvicorn when set in environment."""
    with patch.dict(
        os.environ,
        {
            "TOOLBRIDGE_API_HOST": "0.0.0.0",
            "TOOLBRIDGE_API_PORT": "8443",
            "TOOLBRIDGE_SSL_KEYFILE": "/etc/ssl/privkey.pem",
            "TOOLBRIDGE_SSL_CERTFILE": "/etc/ssl/cert.pem",
        },
    ):
        with patch("uvicorn.run") as mock_uvicorn:
            main()
            mock_uvicorn.assert_called_once_with(
                "toolbridge.api.app:app",
                host="0.0.0.0",
                port=8443,
                reload=False,
                ssl_keyfile="/etc/ssl/privkey.pem",
                ssl_certfile="/etc/ssl/cert.pem",
            )


def test_toolbridge_port_env_var_precedence_in_main() -> None:
    """Verify main() binds to Render dynamic PORT environment variable if present."""
    with patch.dict(
        os.environ,
        {
            "PORT": "10000",
            "TOOLBRIDGE_API_HOST": "0.0.0.0",
            "TOOLBRIDGE_API_PORT": "8000",
        },
    ):
        with patch("uvicorn.run") as mock_uvicorn:
            main()
            mock_uvicorn.assert_called_once_with(
                "toolbridge.api.app:app",
                host="0.0.0.0",
                port=10000,
                reload=False,
                ssl_keyfile=None,
                ssl_certfile=None,
            )
