"""Integration and security tests for Phase 1: Governance & Dashboard Decoupling.

Verifies that:
1. Direct in-process execution fallback (`invoke_inprocess_tool`) is completely removed.
2. The Streamlit dashboard source contains zero imports of upstream server classes.
3. All tool invocations flow strictly over HTTP through `POST /api/v1/tools/invoke`.
4. Authentication, RBAC, schema validation, and audit recording are enforced by the gateway.
5. If the FastAPI gateway is unavailable, invocations fail safely with HTTP 503 and clear guidance,
   with no fallback to direct upstream execution.
"""
from __future__ import annotations

import asyncio
from pathlib import Path
import socket
import sys
import threading
import time
import pytest
import uvicorn
from sqlmodel import select

from toolbridge.api.app import create_app
from toolbridge.client.manager import MCPClientManager
from toolbridge.client.registry import ServerRegistry
from toolbridge.dashboard.app import invoke_api_tool
import toolbridge.dashboard.app as dash_app
from toolbridge.db.session import get_session, init_db
from toolbridge.models.audit import AuditLogRecord
from toolbridge.models.server import TransportType, UpstreamServerConfig
from toolbridge.security.rate_limiter import SlidingWindowRateLimiter

ADMIN_KEY = "test_admin_key_32_characters_long_toolbridge_sec"
OPERATOR_KEY = "test_operator_key_32_chars_long_toolbridge_sec"
READONLY_KEY = "test_readonly_key_32_chars_long_toolbridge_sec"


def _get_free_port() -> int:
    """Acquire an available loopback port from the OS."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
async def live_api_gateway(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Spin up a real, live FastAPI management gateway in a background thread."""
    monkeypatch.setenv("TOOLBRIDGE_ADMIN_KEY", ADMIN_KEY)
    monkeypatch.setenv("TOOLBRIDGE_OPERATOR_KEY", OPERATOR_KEY)
    monkeypatch.setenv("TOOLBRIDGE_READONLY_KEY", READONLY_KEY)
    monkeypatch.setenv("TOOLBRIDGE_ALLOW_DYNAMIC_SERVERS", "true")

    db_path = tmp_path / "dashboard_decoupling_test.db"
    db_url = f"sqlite+aiosqlite:///{db_path}"
    monkeypatch.setenv("TOOLBRIDGE_SQLITE_URL", db_url)

    await init_db()

    sandbox = tmp_path / "decoupling_sandbox"
    sandbox.mkdir()
    (sandbox / "sample.txt").write_text("Gateway decoupled test content", encoding="utf-8")

    registry = ServerRegistry()
    await registry.register_server(
        UpstreamServerConfig(
            id="filesystem",
            name="Sandboxed Filesystem Server",
            transport=TransportType.STDIO,
            command=sys.executable,
            args=["-m", "toolbridge.upstreams.filesystem.server"],
            env={"FILESYSTEM_SANDBOX_ROOT": str(sandbox)},
        )
    )

    manager = MCPClientManager(registry=registry)
    await manager.connect_all()

    limiter = SlidingWindowRateLimiter(max_requests_per_minute=60)
    app = create_app(registry=registry, client_manager=manager, rate_limiter=limiter)

    port = _get_free_port()
    base_url = f"http://127.0.0.1:{port}"

    server_config = uvicorn.Config(
        app=app,
        host="127.0.0.1",
        port=port,
        log_level="warning",
    )
    server = uvicorn.Server(server_config)

    def _run_server():
        asyncio.run(server.serve())

    thread = threading.Thread(target=_run_server, daemon=True)
    thread.start()

    # Wait for server to become responsive
    max_wait = 5.0
    start = time.perf_counter()
    import requests
    while time.perf_counter() - start < max_wait:
        try:
            r = requests.get(f"{base_url}/health", timeout=0.5)
            if r.status_code == 200:
                break
        except Exception:
            time.sleep(0.1)

    yield base_url, db_path, sandbox

    # Cleanup
    server.should_exit = True
    thread.join(timeout=2.0)
    await manager.disconnect_all()


@pytest.mark.integration
def test_inprocess_tool_execution_removed():
    """Verify that invoke_inprocess_tool and _record_audit_event do not exist in dashboard."""
    assert not hasattr(dash_app, "invoke_inprocess_tool"), (
        "CRITICAL DEFECT: invoke_inprocess_tool() must be completely removed from dashboard"
    )
    assert not hasattr(dash_app, "_record_audit_event"), (
        "_record_audit_event() must not exist in dashboard; audit recording is owned by FastAPI gateway"
    )


@pytest.mark.integration
def test_dashboard_source_contains_no_upstream_imports():
    """Verify that the dashboard source code contains zero direct imports of upstream servers."""
    source_path = Path(dash_app.__file__)
    source_text = source_path.read_text(encoding="utf-8")

    forbidden_tokens = [
        "invoke_inprocess_tool",
        "FilesystemMCPServer",
        "PostgresMCPServer",
        "GitHubMCPServer",
    ]
    for token in forbidden_tokens:
        assert token not in source_text, (
            f"Architecture violation: '{token}' found in dashboard/app.py source code"
        )


@pytest.mark.integration
def test_invoke_api_tool_backend_unavailable():
    """Verify that when FastAPI is unreachable, invoke_api_tool returns HTTP 503 with offline details."""
    unused_port = _get_free_port()
    offline_url = f"http://127.0.0.1:{unused_port}"

    resp = invoke_api_tool(
        api_url=offline_url,
        api_key="any_key_value_not_used_when_offline",
        tool_name="filesystem__read_file",
        arguments={"path": "sample.txt"},
    )

    assert resp["status_code"] == 503
    assert resp["success"] is False
    assert "Gateway Backend Offline" in resp["data"]["detail"]
    assert "python -m toolbridge.api.app" in resp["data"]["detail"]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_invoke_api_tool_successful_http_invocation(live_api_gateway):
    """Verify that dashboard executes tools successfully through the live FastAPI gateway."""
    base_url, _, _ = live_api_gateway

    resp = invoke_api_tool(
        api_url=base_url,
        api_key=OPERATOR_KEY,
        tool_name="filesystem__echo",
        arguments={"message": "Phase 1 Decoupling Verified"},
    )

    assert resp["status_code"] == 200
    assert resp["success"] is True
    assert resp["data"]["status"] == "success"
    assert resp["data"]["tool_name"] == "filesystem__echo"
    assert resp["data"]["result"] == "Phase 1 Decoupling Verified"


@pytest.mark.integration
@pytest.mark.asyncio
async def test_invoke_api_tool_missing_or_invalid_api_key(live_api_gateway):
    """Verify that missing or invalid API keys are strictly rejected by the gateway."""
    base_url, _, _ = live_api_gateway

    # 1. Missing key
    resp_no_key = invoke_api_tool(
        api_url=base_url,
        api_key="",
        tool_name="filesystem__echo",
        arguments={"message": "unauthenticated"},
    )
    assert resp_no_key["status_code"] == 401
    assert resp_no_key["success"] is False
    assert "Missing authentication credentials" in str(resp_no_key["data"])

    # 2. Invalid key
    resp_invalid_key = invoke_api_tool(
        api_url=base_url,
        api_key="invalid_unknown_key_32_characters_long_sec",
        tool_name="filesystem__echo",
        arguments={"message": "unauthenticated"},
    )
    assert resp_invalid_key["status_code"] == 401
    assert resp_invalid_key["success"] is False
    assert "Invalid API Key" in str(resp_invalid_key["data"])


@pytest.mark.integration
@pytest.mark.asyncio
async def test_invoke_api_tool_rbac_and_permission_enforcement(live_api_gateway):
    """Verify that RBAC policy checks are strictly enforced by the gateway for dashboard calls."""
    base_url, _, _ = live_api_gateway

    # READONLY role attempting to invoke SENSITIVE tool (filesystem__write_file)
    resp = invoke_api_tool(
        api_url=base_url,
        api_key=READONLY_KEY,
        tool_name="filesystem__write_file",
        arguments={"path": "forbidden.txt", "content": "bypass attempt", "overwrite": True},
    )

    assert resp["status_code"] == 403
    assert resp["success"] is False
    detail = resp["data"].get("detail", "")
    assert "Role 'readonly' is not authorized" in detail


@pytest.mark.integration
@pytest.mark.asyncio
async def test_dashboard_invocation_records_audit_trail_through_gateway(live_api_gateway):
    """Verify that every tool call from the dashboard produces an immutable audit record via FastAPI."""
    base_url, _, _ = live_api_gateway

    resp = invoke_api_tool(
        api_url=base_url,
        api_key=OPERATOR_KEY,
        tool_name="filesystem__read_file",
        arguments={"path": "sample.txt"},
    )
    assert resp["status_code"] == 200
    assert resp["success"] is True

    # Inspect the persistent SQLite database to confirm the audit event was logged by FastAPI
    async with get_session() as session:
        statement = select(AuditLogRecord).where(AuditLogRecord.tool_name == "filesystem__read_file")
        results = await session.execute(statement)
        records = results.scalars().all()

        assert len(records) >= 1
        record = records[-1]
        assert record.caller_role == "operator"
        assert record.status == "SUCCESS"
        assert record.server_id == "filesystem"
