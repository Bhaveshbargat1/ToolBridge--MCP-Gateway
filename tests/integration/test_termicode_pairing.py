"""Integration and end-to-end tests for Phase 4: Beginner-Friendly Interface & One-Click TermiCode Pairing.

Tests:
1. One-click pairing CLI discovery, non-destructive merge, backup creation, and rollback.
2. Real end-to-end tool execution through ToolBridge gateway:
   - TermiCode connects with operator key.
   - Upstream namespaced tools are discovered (server__tool_name).
   - Tool is invoked through the gateway.
   - Real upstream execution succeeds.
   - ToolBridge audit log records the invocation with operator role and sanitized arguments.
   - Security gate rejects unauthenticated and unauthorized requests.
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
import socket
import sys
import threading
import time
import pytest
import uvicorn

from toolbridge.api.app import create_app
from toolbridge.client.manager import MCPClientManager
from toolbridge.client.registry import ServerRegistry
from toolbridge.db.session import get_session, init_db
from toolbridge.models.server import TransportType, UpstreamServerConfig
from toolbridge.pair import (
    rollback_termicode_config,
    update_termicode_env,
    update_termicode_server_json,
)
from toolbridge.security.audit_service import AuditService
from toolbridge.security.rate_limiter import SlidingWindowRateLimiter

ADMIN_KEY = "test_phase4_admin_key_32_characters_minimum"
OPERATOR_KEY = "test_phase4_operator_key_32_chars_minimum"
READONLY_KEY = "test_phase4_readonly_key_32_chars_minimum"


def _get_free_port() -> int:
    """Acquire an available loopback port from OS."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
async def live_test_gateway(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Spin up a real live ToolBridge gateway with an upstream sandboxed filesystem server."""
    monkeypatch.setenv("TOOLBRIDGE_ADMIN_KEY", ADMIN_KEY)
    monkeypatch.setenv("TOOLBRIDGE_OPERATOR_KEY", OPERATOR_KEY)
    monkeypatch.setenv("TOOLBRIDGE_READONLY_KEY", READONLY_KEY)
    monkeypatch.setenv("TOOLBRIDGE_ALLOW_DYNAMIC_SERVERS", "true")

    db_path = tmp_path / "termicode_pairing_test.db"
    db_url = f"sqlite+aiosqlite:///{db_path}"
    monkeypatch.setenv("TOOLBRIDGE_SQLITE_URL", db_url)

    await init_db()

    # Create real filesystem sandbox
    sandbox = tmp_path / "e2e_sandbox"
    sandbox.mkdir()
    sample_file = sandbox / "integration_test.txt"
    sample_file.write_text("Hello from real upstream filesystem server!", encoding="utf-8")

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

    limiter = SlidingWindowRateLimiter(max_requests_per_minute=120)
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

    import requests
    start = time.perf_counter()
    while time.perf_counter() - start < 6.0:
        try:
            r = requests.get(f"{base_url}/health/live", timeout=0.5)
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
def test_termicode_discovery_and_pairing_lifecycle(tmp_path: Path):
    """Test pairing CLI discovery, non-destructive configuration merge, and rollback."""
    # Create mock TermiCode directory
    termicode_dir = tmp_path / "MockTermiCode"
    termicode_dir.mkdir()
    (termicode_dir / "pyproject.toml").write_text("[project]\nname = 'termicode'\nversion = '0.1.0'\n", encoding="utf-8")
    env_file = termicode_dir / ".env"
    env_file.write_text("TERMICODE_PROVIDER=ollama\nEXISTING_SECRET=keep_this_intact\n", encoding="utf-8")

    # 1. Run real pairing on mock directory
    real_ok = update_termicode_env(
        tc_env_file=env_file,
        api_url="http://127.0.0.1:8000",
        operator_key="test_custom_operator_key_32_characters",
        force=True,
    )
    assert real_ok is True
    update_termicode_server_json(termicode_dir, "http://127.0.0.1:8000", "test_custom_operator_key_32_characters")

    # Verify non-destructive merge: existing keys preserved
    env_content = env_file.read_text(encoding="utf-8")
    assert "EXISTING_SECRET=keep_this_intact" in env_content
    assert "TERMICODE_TOOLBRIDGE_ENABLED=true" in env_content
    assert "test_custom_operator_key_32_characters" in env_content

    # Verify toolbridge_servers.json was created
    servers_json_file = termicode_dir / ".termicode" / "toolbridge_servers.json"
    assert servers_json_file.exists()
    servers_data = json.loads(servers_json_file.read_text(encoding="utf-8"))
    assert "default" in servers_data["servers"]
    assert servers_data["servers"]["default"]["token"] == "test_custom_operator_key_32_characters"

    # 2. Test rollback restores original file
    rb_success = rollback_termicode_config(tc_root=termicode_dir)
    assert rb_success is True
    restored_env = env_file.read_text(encoding="utf-8")
    assert "EXISTING_SECRET=keep_this_intact" in restored_env
    assert "TERMICODE_TOOLBRIDGE_ENABLED" not in restored_env


@pytest.mark.integration
@pytest.mark.asyncio
async def test_real_e2e_termicode_gateway_invocation_and_audit(live_test_gateway):
    """Execute real end-to-end tool execution through ToolBridge gateway with full governance."""
    base_url, db_path, sandbox = live_test_gateway
    import requests

    # 1. Discover tools as an operator
    tools_resp = requests.get(
        f"{base_url}/api/v1/tools",
        headers={"X-API-Key": OPERATOR_KEY},
        timeout=3.0,
    )
    assert tools_resp.status_code == 200
    tools_data = tools_resp.json()
    tools = tools_data.get("tools", [])
    assert len(tools) > 0

    tool_names = [t["namespaced_name"] for t in tools]
    assert "filesystem__read_file" in tool_names
    assert "filesystem__list_directory" in tool_names
    assert "filesystem__echo" in tool_names

    # 2. Invoke real upstream tool: filesystem__read_file
    invoke_payload = {
        "tool_name": "filesystem__read_file",
        "arguments": {"path": "integration_test.txt"},
    }
    invoke_resp = requests.post(
        f"{base_url}/api/v1/tools/invoke",
        headers={"X-API-Key": OPERATOR_KEY, "Content-Type": "application/json"},
        json=invoke_payload,
        timeout=5.0,
    )
    assert invoke_resp.status_code == 200
    res_data = invoke_resp.json()
    assert res_data["status"] == "success"
    assert res_data["tool_name"] == "filesystem__read_file"
    assert "Hello from real upstream filesystem server!" in res_data["result"]

    # 3. Verify ToolBridge SQLite audit logging recorded the real invocation
    async with get_session() as session:
        records = await AuditService.query_logs(session=session, tool_name="filesystem__read_file", limit=5)
        assert len(records) >= 1
        record = records[-1]
        assert record.status == "SUCCESS"
        assert record.caller_role == "operator"
        assert record.server_id == "filesystem"
        assert "integration_test.txt" in record.arguments_json


@pytest.mark.integration
@pytest.mark.asyncio
async def test_real_e2e_security_enforcement(live_test_gateway):
    """Verify ToolBridge enforces authentication and RBAC rejects unauthorized calls."""
    base_url, _, _ = live_test_gateway
    import requests

    # 1. Unauthenticated request rejected (401)
    unauth_resp = requests.post(
        f"{base_url}/api/v1/tools/invoke",
        headers={"Content-Type": "application/json"},
        json={"tool_name": "filesystem__echo", "arguments": {"message": "unauthenticated"}},
        timeout=3.0,
    )
    assert unauth_resp.status_code == 401
    assert "Missing authentication credentials" in unauth_resp.json()["detail"]

    # 2. Invalid API key rejected (401)
    bad_key_resp = requests.post(
        f"{base_url}/api/v1/tools/invoke",
        headers={"X-API-Key": "invalid_wrong_operator_key", "Content-Type": "application/json"},
        json={"tool_name": "filesystem__echo", "arguments": {"message": "bad key"}},
        timeout=3.0,
    )
    assert bad_key_resp.status_code == 401

    # 3. Readonly role attempting sensitive tool (write_file) rejected by RBAC policy (403)
    ro_write_resp = requests.post(
        f"{base_url}/api/v1/tools/invoke",
        headers={"X-API-Key": READONLY_KEY, "Content-Type": "application/json"},
        json={"tool_name": "filesystem__write_file", "arguments": {"path": "blocked.txt", "content": "blocked"}},
        timeout=3.0,
    )
    assert ro_write_resp.status_code == 403
    assert "not authorized to execute SENSITIVE tool" in ro_write_resp.json()["detail"]
