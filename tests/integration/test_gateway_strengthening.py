"""Integration tests for ToolBridge Gateway strengthening (health, test tools, CORS, logging)."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from httpx import ASGITransport, AsyncClient
from mcp.types import CallToolRequestParams

from toolbridge.api.app import create_app
from toolbridge.client.manager import MCPClientManager
from toolbridge.client.registry import ServerRegistry
from toolbridge.db.session import init_db
from toolbridge.models.server import TransportType, UpstreamServerConfig
from toolbridge.security.rate_limiter import SlidingWindowRateLimiter
from toolbridge.server.gateway import ToolBridgeGatewayServer

ADMIN_KEY = "test_admin_key_32_characters_long_toolbridge_sec"
OPERATOR_KEY = "test_operator_key_32_chars_long_toolbridge_sec"
READONLY_KEY = "test_readonly_key_32_chars_long_toolbridge_sec"


@pytest.fixture
async def gateway_client(tmp_path: Path):
    """Setup test FastAPI app with in-memory SQLite and isolated sandbox."""
    os.environ["TOOLBRIDGE_ADMIN_KEY"] = ADMIN_KEY
    os.environ["TOOLBRIDGE_OPERATOR_KEY"] = OPERATOR_KEY
    os.environ["TOOLBRIDGE_READONLY_KEY"] = READONLY_KEY
    os.environ["TOOLBRIDGE_ALLOW_DYNAMIC_SERVERS"] = "true"

    db_file = tmp_path / "gateway_test.db"
    os.environ["TOOLBRIDGE_SQLITE_URL"] = f"sqlite+aiosqlite:///{db_file}"
    await init_db()

    sandbox = tmp_path / "gateway_sandbox"
    sandbox.mkdir()

    registry = ServerRegistry()
    await registry.register_server(
        UpstreamServerConfig(
            id="filesystem",
            name="Filesystem Server",
            transport=TransportType.STDIO,
            command=sys.executable,
            args=["-m", "toolbridge.upstreams.filesystem.server"],
            env={"FILESYSTEM_SANDBOX_ROOT": str(sandbox)},
        )
    )

    manager = MCPClientManager(registry=registry)
    await manager.connect_all()

    rate_limiter = SlidingWindowRateLimiter(max_requests_per_minute=30)
    app = create_app(registry=registry, client_manager=manager, rate_limiter=rate_limiter)

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        yield client, registry, manager, sandbox

    await manager.disconnect_all()


@pytest.mark.asyncio
async def test_health_check_endpoint(gateway_client):
    """Verify ToolBridge /health endpoint returns HTTP 200, status=healthy, and ok=True."""
    client, _, _, _ = gateway_client
    res = await client.get("/health")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "healthy"
    assert data["ok"] is True
    assert data["total_servers"] >= 1
    assert data["connected_servers"] >= 1
    assert data["total_tools"] >= 1


@pytest.mark.asyncio
async def test_tools_list_contains_test_tools(gateway_client):
    """Verify tool discovery exposes filesystem__echo and filesystem__ping test tools."""
    client, _, _, _ = gateway_client
    res = await client.get("/api/v1/tools", headers={"X-API-Key": READONLY_KEY})
    assert res.status_code == 200
    data = res.json()
    assert data["total"] >= 2
    tool_names = [t["namespaced_name"] for t in data["tools"]]
    assert "filesystem__echo" in tool_names
    assert "filesystem__ping" in tool_names

    echo_tool = next(t for t in data["tools"] if t["namespaced_name"] == "filesystem__echo")
    assert echo_tool["sensitivity_tier"] == "SAFE"


@pytest.mark.asyncio
async def test_execute_echo_tool_via_rest_api(gateway_client):
    """Verify executing filesystem__echo via REST API returns the transmitted message."""
    client, _, _, _ = gateway_client
    payload = {
        "tool_name": "filesystem__echo",
        "arguments": {"message": "integration test message 123"},
    }
    res = await client.post(
        "/api/v1/tools/invoke",
        json=payload,
        headers={"X-API-Key": READONLY_KEY},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "success"
    assert data["tool_name"] == "filesystem__echo"
    assert data["result"] == "integration test message 123"


@pytest.mark.asyncio
async def test_execute_unnamespaced_echo_via_rest_api(gateway_client):
    """Verify executing 'echo' without namespace prefix resolves and executes successfully."""
    client, _, _, _ = gateway_client
    payload = {
        "tool_name": "echo",
        "arguments": {"message": "ping-pong connectivity verified"},
    }
    res = await client.post(
        "/api/v1/tools/invoke",
        json=payload,
        headers={"X-API-Key": READONLY_KEY},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "success"
    assert data["result"] == "ping-pong connectivity verified"


@pytest.mark.asyncio
async def test_execute_ping_tool_via_rest_api(gateway_client):
    """Verify executing filesystem__ping returns pong acknowledgment."""
    client, _, _, _ = gateway_client
    payload = {
        "tool_name": "filesystem__ping",
        "arguments": {"payload": "agent_heartbeat"},
    }
    res = await client.post(
        "/api/v1/tools/invoke",
        json=payload,
        headers={"X-API-Key": READONLY_KEY},
    )
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "success"
    assert data["result"] == "pong: agent_heartbeat"


@pytest.mark.asyncio
async def test_tool_execution_requires_authentication(gateway_client):
    """Verify unauthenticated requests to invoke tools are rejected with 401."""
    client, _, _, _ = gateway_client

    # Missing API key
    res_no_auth = await client.post(
        "/api/v1/tools/invoke",
        json={"tool_name": "filesystem__echo", "arguments": {"message": "test"}},
    )
    assert res_no_auth.status_code == 401
    assert "Missing authentication" in res_no_auth.json()["detail"]

    # Invalid API key
    res_invalid_key = await client.post(
        "/api/v1/tools/invoke",
        json={"tool_name": "filesystem__echo", "arguments": {"message": "test"}},
        headers={"X-API-Key": "invalid_api_key_not_matching_any_role_key"},
    )
    assert res_invalid_key.status_code == 401
    assert "Invalid API Key" in res_invalid_key.json()["detail"]


@pytest.mark.asyncio
async def test_cors_headers_present(gateway_client):
    """Verify CORS headers are returned for allowed origins."""
    client, _, _, _ = gateway_client
    headers = {"Origin": "http://localhost", "X-API-Key": READONLY_KEY}
    res = await client.get("/health", headers=headers)
    assert res.status_code == 200
    assert "access-control-allow-origin" in res.headers


@pytest.mark.asyncio
async def test_mcp_gateway_server_list_and_call_echo(gateway_client):
    """Verify MCP gateway server protocol handles tools/list and tools/call for echo."""
    _, registry, manager, _ = gateway_client
    server = ToolBridgeGatewayServer(client_manager=manager, registry=registry)

    # 1. Test tools/list
    list_res = await server._handle_list_tools(ctx=MagicMock(), params=None)
    tool_names = [t.name for t in list_res.tools]
    assert "filesystem__echo" in tool_names

    # 2. Test tools/call
    call_params = CallToolRequestParams(
        name="filesystem__echo",
        arguments={"message": "mcp stdio echo test"},
    )
    call_res = await server._handle_call_tool(ctx=MagicMock(), params=call_params)
    assert call_res.is_error is False
    assert len(call_res.content) == 1
    assert call_res.content[0].text == "mcp stdio echo test"
