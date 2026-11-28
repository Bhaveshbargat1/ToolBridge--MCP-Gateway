"""Automated Security Tests for Phase 2: Credential Hardening & Secret Protection.

Validates:
1. API startup fails when required keys are missing or invalid.
2. No hardcoded fallback credentials exist in application or dashboard code.
3. No active API keys appear in rendered HTML or client-side bundles (development or production).
4. window.__TOOLBRIDGE_DEV_KEYS__ is completely removed.
5. Missing API keys return HTTP 401 with clear errors without secret exposure.
6. Invalid API keys return HTTP 401 without reflecting secrets.
7. Secrets are redacted from logs and SQLite audit records.
8. Authentication and RBAC functionality (Admin, Operator, Readonly) remains strictly intact.
"""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import patch
import pytest
from httpx import ASGITransport, AsyncClient

from toolbridge.api.app import create_app, validate_startup_credentials
from toolbridge.client.manager import MCPClientManager
from toolbridge.client.registry import ServerRegistry
from toolbridge.db.session import get_session, init_db
from toolbridge.models.server import TransportType, UpstreamServerConfig
from toolbridge.security.audit_service import AuditService
from toolbridge.security.sanitizer import SecretSanitizer

ADMIN_KEY = "test_phase2_admin_key_32_characters_long_abcdef123"
OPERATOR_KEY = "test_phase2_operator_key_32_characters_long_456789"
READONLY_KEY = "test_phase2_readonly_key_32_characters_long_987654"


# ==============================================================================
# 1. Startup Credential Validation Tests
# ==============================================================================

@pytest.mark.security
def test_startup_fails_when_all_keys_missing() -> None:
    """Verify validate_startup_credentials fails fast when no keys are in environment."""
    with patch.dict(os.environ, {}, clear=True):
        with pytest.raises(RuntimeError) as exc_info:
            validate_startup_credentials()
        msg = str(exc_info.value)
        assert "Missing required API keys in environment" in msg
        assert "TOOLBRIDGE_ADMIN_KEY" in msg
        assert "TOOLBRIDGE_OPERATOR_KEY" in msg
        assert "TOOLBRIDGE_READONLY_KEY" in msg


@pytest.mark.security
def test_startup_fails_when_single_key_missing() -> None:
    """Verify validate_startup_credentials identifies the exact missing environment variable."""
    with patch.dict(
        os.environ,
        {
            "TOOLBRIDGE_ADMIN_KEY": ADMIN_KEY,
            "TOOLBRIDGE_OPERATOR_KEY": OPERATOR_KEY,
            # TOOLBRIDGE_READONLY_KEY is omitted
        },
        clear=True,
    ):
        with pytest.raises(RuntimeError) as exc_info:
            validate_startup_credentials()
        msg = str(exc_info.value)
        assert "Missing required API keys in environment: TOOLBRIDGE_READONLY_KEY" in msg
        assert "TOOLBRIDGE_ADMIN_KEY" not in msg.split("Missing required API keys in environment:")[1].split("\n")[0]


@pytest.mark.security
def test_startup_fails_when_key_is_known_insecure_placeholder() -> None:
    """Verify startup fails fast if a key matches an insecure placeholder or pattern."""
    with patch.dict(
        os.environ,
        {
            "TOOLBRIDGE_ADMIN_KEY": "change-this-to-a-strong-random-api-key-in-production",
            "TOOLBRIDGE_OPERATOR_KEY": OPERATOR_KEY,
            "TOOLBRIDGE_READONLY_KEY": READONLY_KEY,
        },
        clear=True,
    ):
        with pytest.raises(RuntimeError) as exc_info:
            validate_startup_credentials()
        msg = str(exc_info.value)
        assert "insecure" in msg.lower()
        # Ensure secret value is never printed
        assert "change-this" not in msg


@pytest.mark.security
def test_startup_fails_when_key_too_short() -> None:
    """Verify startup fails fast if an API key is under 32 characters."""
    with patch.dict(
        os.environ,
        {
            "TOOLBRIDGE_ADMIN_KEY": "short_admin_key_only_24_ch",
            "TOOLBRIDGE_OPERATOR_KEY": OPERATOR_KEY,
            "TOOLBRIDGE_READONLY_KEY": READONLY_KEY,
        },
        clear=True,
    ):
        with pytest.raises(RuntimeError) as exc_info:
            validate_startup_credentials()
        msg = str(exc_info.value)
        assert "too short" in msg.lower()
        assert "short_admin_key" not in msg


@pytest.mark.security
def test_startup_succeeds_with_valid_keys() -> None:
    """Verify validate_startup_credentials passes cleanly with valid 32+ char keys."""
    with patch.dict(
        os.environ,
        {
            "TOOLBRIDGE_ADMIN_KEY": ADMIN_KEY,
            "TOOLBRIDGE_OPERATOR_KEY": OPERATOR_KEY,
            "TOOLBRIDGE_READONLY_KEY": READONLY_KEY,
        },
        clear=True,
    ):
        # Should not raise
        validate_startup_credentials()


# ==============================================================================
# 2. Source Code Static Audit Tests (No Hardcoded Fallbacks)
# ==============================================================================

@pytest.mark.security
def test_no_hardcoded_fallback_credentials_in_app_source() -> None:
    """Verify src/toolbridge/api/app.py contains zero fallback assignments or hardcoded secrets."""
    app_py_path = Path(__file__).resolve().parents[2] / "src" / "toolbridge" / "api" / "app.py"
    content = app_py_path.read_text(encoding="utf-8")

    assert "setdefault(\"TOOLBRIDGE_ADMIN_KEY\"" not in content
    assert "setdefault(\"TOOLBRIDGE_OPERATOR_KEY\"" not in content
    assert "setdefault(\"TOOLBRIDGE_READONLY_KEY\"" not in content
    assert "toolbridge_admin_sec_token_9999_key_prod_v1" not in content
    assert "toolbridge_operator_sec_token_8888_prod_v1" not in content
    assert "toolbridge_readonly_sec_token_7777_prod_v1" not in content


@pytest.mark.security
def test_no_hardcoded_fallback_credentials_in_dashboard_source() -> None:
    """Verify src/toolbridge/dashboard/app.py does not fall back to a hardcoded admin key."""
    dashboard_py_path = Path(__file__).resolve().parents[2] / "src" / "toolbridge" / "dashboard" / "app.py"
    content = dashboard_py_path.read_text(encoding="utf-8")

    assert "toolbridge_admin_sec_token_9999_key_prod_v1" not in content


# ==============================================================================
# 3. DOM & HTML Secret Injection Tests
# ==============================================================================

@pytest.mark.security
@pytest.mark.asyncio
async def test_no_active_secrets_or_dev_keys_in_development_mode() -> None:
    """Verify GET / never injects active API keys or dev scripts even in development mode."""
    with patch.dict(
        os.environ,
        {
            "TOOLBRIDGE_ENVIRONMENT": "development",
            "TOOLBRIDGE_ADMIN_KEY": ADMIN_KEY,
            "TOOLBRIDGE_OPERATOR_KEY": OPERATOR_KEY,
            "TOOLBRIDGE_READONLY_KEY": READONLY_KEY,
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

            assert "window.__TOOLBRIDGE_DEV_KEYS__" not in html
            assert 'id="tb-env-keys"' not in html
            assert ADMIN_KEY not in html
            assert OPERATOR_KEY not in html
            assert READONLY_KEY not in html


@pytest.mark.security
@pytest.mark.asyncio
async def test_no_active_secrets_or_dev_keys_in_production_mode() -> None:
    """Verify GET / never injects active API keys in production mode."""
    with patch.dict(
        os.environ,
        {
            "TOOLBRIDGE_ENVIRONMENT": "production",
            "TOOLBRIDGE_ADMIN_KEY": ADMIN_KEY,
            "TOOLBRIDGE_OPERATOR_KEY": OPERATOR_KEY,
            "TOOLBRIDGE_READONLY_KEY": READONLY_KEY,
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

            assert "window.__TOOLBRIDGE_DEV_KEYS__" not in html
            assert 'id="tb-env-keys"' not in html
            assert ADMIN_KEY not in html
            assert OPERATOR_KEY not in html
            assert READONLY_KEY not in html


@pytest.mark.security
def test_static_index_html_does_not_contain_dev_keys_or_localstorage_persistence() -> None:
    """Verify index.html template does not assign to localStorage or declare devKeys."""
    index_html_path = Path(__file__).resolve().parents[2] / "src" / "toolbridge" / "api" / "static" / "index.html"
    content = index_html_path.read_text(encoding="utf-8")

    assert "window.__TOOLBRIDGE_DEV_KEYS__" not in content
    assert "localStorage.setItem" not in content
    assert "sessionStorage" in content  # Documented ephemeral storage


# ==============================================================================
# 4. Authentication Error & Secret Containment Tests
# ==============================================================================

@pytest.mark.security
@pytest.mark.asyncio
async def test_missing_credentials_returns_401_without_leaks(tmp_path: Path, monkeypatch) -> None:
    """Verify missing credentials return HTTP 401 with standard message and no leaks."""
    monkeypatch.setenv("TOOLBRIDGE_SQLITE_URL", f"sqlite+aiosqlite:///{tmp_path / 'sec.db'}")
    monkeypatch.setenv("TOOLBRIDGE_ADMIN_KEY", ADMIN_KEY)
    monkeypatch.setenv("TOOLBRIDGE_OPERATOR_KEY", OPERATOR_KEY)
    monkeypatch.setenv("TOOLBRIDGE_READONLY_KEY", READONLY_KEY)

    await init_db()
    registry = ServerRegistry()
    manager = MCPClientManager(registry=registry)
    app = create_app(registry=registry, client_manager=manager)
    transport = ASGITransport(app=app)

    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # No credentials provided
        res = await client.get("/api/v1/servers")
        assert res.status_code == 401
        data = res.json()
        assert "Missing authentication credentials" in data["detail"]
        assert ADMIN_KEY not in str(data)


@pytest.mark.security
@pytest.mark.asyncio
async def test_invalid_credentials_returns_401_without_reflecting_attempt(tmp_path: Path, monkeypatch) -> None:
    """Verify invalid credentials return 401 and never reflect caller key or server keys."""
    monkeypatch.setenv("TOOLBRIDGE_SQLITE_URL", f"sqlite+aiosqlite:///{tmp_path / 'sec.db'}")
    monkeypatch.setenv("TOOLBRIDGE_ADMIN_KEY", ADMIN_KEY)
    monkeypatch.setenv("TOOLBRIDGE_OPERATOR_KEY", OPERATOR_KEY)
    monkeypatch.setenv("TOOLBRIDGE_READONLY_KEY", READONLY_KEY)

    await init_db()
    registry = ServerRegistry()
    manager = MCPClientManager(registry=registry)
    app = create_app(registry=registry, client_manager=manager)
    transport = ASGITransport(app=app)

    attacker_token = "attacker_provided_secret_token_value_99999"

    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.get("/api/v1/servers", headers={"X-API-Key": attacker_token})
        assert res.status_code == 401
        data = res.json()
        assert "Invalid API Key. Access denied." in data["detail"]
        assert attacker_token not in str(data)
        assert ADMIN_KEY not in str(data)


# ==============================================================================
# 5. Secret Redaction Tests (Sanitizer & Audit Logs)
# ==============================================================================

@pytest.mark.security
def test_secret_sanitizer_redacts_tokens_and_passwords() -> None:
    """Verify SecretSanitizer masks tokens, keys, and credentials."""
    payload = {
        "api_key": "secret_key_12345",
        "token": "tok_abcdef123456",
        "password": "super_secret_password",
        "safe_field": "public_data",
        "nested": {
            "private_key": "-----BEGIN RSA PRIVATE KEY-----",
            "bearer_string": "Authorization: Bearer my_secret_token_12345",
        },
    }
    sanitized = SecretSanitizer.sanitize(payload)

    assert sanitized["api_key"] == "[REDACTED]"
    assert sanitized["token"] == "[REDACTED]"
    assert sanitized["password"] == "[REDACTED]"
    assert sanitized["safe_field"] == "public_data"
    assert sanitized["nested"]["private_key"] == "[REDACTED]"
    assert "my_secret_token_12345" not in sanitized["nested"]["bearer_string"]


@pytest.mark.security
def test_secret_sanitizer_redacts_toolbridge_and_github_patterns() -> None:
    """Verify toolbridge and github secret patterns in raw strings are masked."""
    raw_str = (
        "Server failed with toolbridge_secret_admin_token_99999 "
        "and token ghp_1234567890abcdef1234567890abcdef"
    )
    cleaned = SecretSanitizer.sanitize(raw_str)
    assert "toolbridge_[REDACTED]" in cleaned
    assert "ghp_[REDACTED]" in cleaned
    assert "toolbridge_secret_admin_token_99999" not in cleaned
    assert "ghp_1234567890" not in cleaned


@pytest.mark.security
@pytest.mark.asyncio
async def test_audit_log_redacts_secrets_in_arguments_and_summary(tmp_path: Path, monkeypatch) -> None:
    """Verify AuditService records sanitized arguments and summary without leaking secrets."""
    db_file = tmp_path / "audit_test.db"
    monkeypatch.setenv("TOOLBRIDGE_SQLITE_URL", f"sqlite+aiosqlite:///{db_file}")
    await init_db()

    secret_key = "toolbridge_secret_operator_key_abcdef123"

    async with get_session() as session:
        record = await AuditService.record_event(
            session=session,
            caller_id="test_runner",
            caller_role="operator",
            tool_name="filesystem__write_file",
            server_id="filesystem",
            arguments={"path": "conf.env", "token": secret_key},
            status="SUCCESS",
            duration_ms=12.5,
            response_summary=f"Wrote configuration with secret: Bearer {secret_key}",
        )

        assert record.id is not None
        assert secret_key not in record.arguments_json
        assert "[REDACTED]" in record.arguments_json
        assert secret_key not in record.response_summary
        assert "Bearer [REDACTED]" in record.response_summary


# ==============================================================================
# 6. Preserved Governance & RBAC Enforcement Tests
# ==============================================================================

@pytest.mark.security
@pytest.mark.asyncio
async def test_rbac_governance_preserved(tmp_path: Path, monkeypatch) -> None:
    """Verify ADMIN, OPERATOR, and READONLY keys function with correct authorization levels."""
    monkeypatch.setenv("TOOLBRIDGE_SQLITE_URL", f"sqlite+aiosqlite:///{tmp_path / 'rbac.db'}")
    monkeypatch.setenv("TOOLBRIDGE_ADMIN_KEY", ADMIN_KEY)
    monkeypatch.setenv("TOOLBRIDGE_OPERATOR_KEY", OPERATOR_KEY)
    monkeypatch.setenv("TOOLBRIDGE_READONLY_KEY", READONLY_KEY)

    await init_db()
    registry = ServerRegistry()
    manager = MCPClientManager(registry=registry)
    app = create_app(registry=registry, client_manager=manager)
    transport = ASGITransport(app=app)

    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 1. READONLY key can list tools (safe)
        res_tools = await client.get("/api/v1/tools", headers={"X-API-Key": READONLY_KEY})
        assert res_tools.status_code == 200

        # 2. READONLY and OPERATOR keys cannot access Admin-only audit logs
        res_audit_ro = await client.get("/api/v1/audit", headers={"X-API-Key": READONLY_KEY})
        assert res_audit_ro.status_code == 403
        assert "Forbidden: Action requires minimum role 'admin'" in res_audit_ro.json()["detail"]

        res_audit_oper = await client.get("/api/v1/audit", headers={"X-API-Key": OPERATOR_KEY})
        assert res_audit_oper.status_code == 403
        assert "Forbidden: Action requires minimum role 'admin'" in res_audit_oper.json()["detail"]

        # 3. ADMIN key can access Admin-only audit logs
        res_audit_admin = await client.get("/api/v1/audit", headers={"X-API-Key": ADMIN_KEY})
        assert res_audit_admin.status_code == 200
        assert "logs" in res_audit_admin.json()
