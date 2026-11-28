"""Integration tests for Streamable HTTP MCP transport in ToolBridge.

Verifies real local MCP Streamable HTTP server interaction, tool discovery,
end-to-end gateway execution pipeline, audit logging, SSRF enforcement, and lifecycle isolation.
"""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import os
from pathlib import Path
import socket
import tempfile
from typing import AsyncGenerator
from httpx import ASGITransport, AsyncClient
from mcp.server.mcpserver import MCPServer
import pytest
from sqlmodel import select
import uvicorn

from toolbridge.api.app import create_app, lifespan
from toolbridge.client.manager import MCPClientManager
from toolbridge.client.registry import ServerRegistry
from toolbridge.db.session import dispose_engine, get_engine, get_session, init_db
from toolbridge.models.audit import AuditLogRecord

ADMIN_KEY = "tb_adm_test_http_key_32chars_long_12345"
OPERATOR_KEY = "tb_opr_test_http_key_32chars_long_12345"
READONLY_KEY = "tb_ro_test_http_key_32chars_long_12345"


def find_free_port() -> int:
    """Find an available TCP port on localhost."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@asynccontextmanager
async def run_test_mcp_http_server(port: int) -> AsyncGenerator[str, None]:
    """Start a real local MCP Streamable HTTP server."""
    mcp_srv = MCPServer("test_http_upstream")

    @mcp_srv.tool()
    def multiply(x: int, y: int) -> int:
        """Multiply two numbers."""
        return x * y

    @mcp_srv.tool()
    def echo_message(msg: str) -> str:
        """Echo a message."""
        return f"Echo: {msg}"

    app = mcp_srv.streamable_http_app()
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)

    server_task = asyncio.create_task(server.serve())
    while not server.started:
        await asyncio.sleep(0.05)

    endpoint_url = f"http://127.0.0.1:{port}/mcp"
    try:
        yield endpoint_url
    finally:
        server.should_exit = True
        try:
            await asyncio.wait_for(server_task, timeout=3.0)
        except Exception:
            pass


@pytest.fixture
async def http_gateway_env():
    """Create an isolated test environment with SQLite and API keys."""
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "test_http_gateway.db"
        db_url = f"sqlite+aiosqlite:///{db_path}"

        old_env = {
            "TOOLBRIDGE_ADMIN_KEY": os.environ.get("TOOLBRIDGE_ADMIN_KEY"),
            "TOOLBRIDGE_OPERATOR_KEY": os.environ.get("TOOLBRIDGE_OPERATOR_KEY"),
            "TOOLBRIDGE_READONLY_KEY": os.environ.get("TOOLBRIDGE_READONLY_KEY"),
            "TOOLBRIDGE_ALLOW_DYNAMIC_SERVERS": os.environ.get("TOOLBRIDGE_ALLOW_DYNAMIC_SERVERS"),
            "TOOLBRIDGE_ALLOW_LOCAL_HTTP_UPSTREAMS": os.environ.get("TOOLBRIDGE_ALLOW_LOCAL_HTTP_UPSTREAMS"),
            "TOOLBRIDGE_SQLITE_URL": os.environ.get("TOOLBRIDGE_SQLITE_URL"),
        }

        os.environ["TOOLBRIDGE_ADMIN_KEY"] = ADMIN_KEY
        os.environ["TOOLBRIDGE_OPERATOR_KEY"] = OPERATOR_KEY
        os.environ["TOOLBRIDGE_READONLY_KEY"] = READONLY_KEY
        os.environ["TOOLBRIDGE_ALLOW_DYNAMIC_SERVERS"] = "true"
        os.environ["TOOLBRIDGE_ALLOW_LOCAL_HTTP_UPSTREAMS"] = "true"
        os.environ["TOOLBRIDGE_SQLITE_URL"] = db_url

        yield {"db_url": db_url}

        await dispose_engine()

        for k, v in old_env.items():
            if v is not None:
                os.environ[k] = v
            else:
                os.environ.pop(k, None)


@pytest.mark.asyncio
async def test_streamable_http_full_pipeline(http_gateway_env):
    """End-to-end verification of Streamable HTTP transport through Gateway API."""
    db_url = http_gateway_env["db_url"]
    engine = get_engine(db_url)
    await init_db(engine)

    port = find_free_port()
    async with run_test_mcp_http_server(port) as upstream_url:
        reg = ServerRegistry()
        mgr = MCPClientManager(registry=reg)
        app = create_app(registry=reg, client_manager=mgr)

        async with lifespan(app):
            async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
                # 1. Register Streamable HTTP server via Admin API
                reg_payload = {
                    "id": "http-calc",
                    "name": "HTTP Calculator Upstream",
                    "transport": "streamable_http",
                    "url": upstream_url,
                    "env": {"Authorization": "Bearer test-token-123"},
                    "enabled": True,
                }
                res = await client.post(
                    "/api/v1/servers",
                    json=reg_payload,
                    headers={"X-API-Key": ADMIN_KEY},
                )
                assert res.status_code == 201, res.text
                reg_data = res.json()["server"]
                assert reg_data["config"]["id"] == "http-calc"
                assert reg_data["config"]["env"]["Authorization"] == "[REDACTED]"

                # 2. Manually connect or verify connected
                conn_res = await client.post(
                    "/api/v1/servers/http-calc/connect",
                    headers={"X-API-Key": OPERATOR_KEY},
                )
                assert conn_res.status_code == 200

                # 3. Verify server status and discovered tools
                srv_res = await client.get("/api/v1/servers/http-calc", headers={"X-API-Key": READONLY_KEY})
                assert srv_res.status_code == 200
                srv_info = srv_res.json()["server"]
                assert srv_info["status"] == "CONNECTED"
                assert srv_info["tool_count"] == 2

                tools_res = await client.get("/api/v1/tools", headers={"X-API-Key": READONLY_KEY})
                assert tools_res.status_code == 200
                tool_names = [t["namespaced_name"] for t in tools_res.json()["tools"]]
                assert "http-calc__multiply" in tool_names
                assert "http-calc__echo_message" in tool_names

                # 4. Invoke tool through gateway execution endpoint: POST /api/v1/tools/invoke
                invoke_res = await client.post(
                    "/api/v1/tools/invoke",
                    json={
                        "tool_name": "http-calc__multiply",
                        "arguments": {"x": 6, "y": 7},
                    },
                    headers={"X-API-Key": OPERATOR_KEY},
                )
                assert invoke_res.status_code == 200, invoke_res.text
                invoke_data = invoke_res.json()
                assert invoke_data["status"] in ("success", "SUCCESS")
                assert "42" in str(invoke_data["result"])

                # 5. Check Audit Log in SQLite
                async with get_session(engine) as session:
                    stmt = select(AuditLogRecord).where(AuditLogRecord.tool_name == "http-calc__multiply")
                    db_logs = (await session.execute(stmt)).scalars().all()
                    assert len(db_logs) >= 1
                    assert db_logs[0].status == "SUCCESS"
                    assert db_logs[0].caller_role == "operator"

                # 6. Disable server and verify tools cleared
                dis_res = await client.post(
                    "/api/v1/servers/http-calc/disable",
                    headers={"X-API-Key": OPERATOR_KEY},
                )
                assert dis_res.status_code == 200

                tools_after_dis = await client.get("/api/v1/tools", headers={"X-API-Key": READONLY_KEY})
                assert "http-calc__multiply" not in [t["namespaced_name"] for t in tools_after_dis.json()["tools"]]

                # 7. Re-enable server and verify reconnect and execution
                en_res = await client.post(
                    "/api/v1/servers/http-calc/enable",
                    headers={"X-API-Key": OPERATOR_KEY},
                )
                assert en_res.status_code == 200

                # Invoke second tool
                invoke2_res = await client.post(
                    "/api/v1/tools/invoke",
                    json={
                        "tool_name": "http-calc__echo_message",
                        "arguments": {"msg": "ToolBridge Rocks"},
                    },
                    headers={"X-API-Key": OPERATOR_KEY},
                )
                assert invoke2_res.status_code == 200
                assert "Echo: ToolBridge Rocks" in str(invoke2_res.json()["result"])


@pytest.mark.asyncio
async def test_streamable_http_ssrf_enforcement_at_api(http_gateway_env):
    """Verify SSRF blocks forbidden targets during server registration."""
    db_url = http_gateway_env["db_url"]
    engine = get_engine(db_url)
    await init_db(engine)

    reg = ServerRegistry()
    mgr = MCPClientManager(registry=reg)
    app = create_app(registry=reg, client_manager=mgr)

    async with lifespan(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
            # 1. Cloud metadata IP 169.254.169.254 is ALWAYS blocked
            res = await client.post(
                "/api/v1/servers",
                json={
                    "id": "bad-metadata",
                    "name": "AWS Metadata",
                    "transport": "streamable_http",
                    "url": "http://169.254.169.254/latest/meta-data/",
                },
                headers={"X-API-Key": ADMIN_KEY},
            )
            assert res.status_code == 400
            assert "cloud metadata" in res.json()["detail"].lower()

            # 2. Loopback blocked when allow_local is disabled
            os.environ["TOOLBRIDGE_ALLOW_LOCAL_HTTP_UPSTREAMS"] = "false"
            res2 = await client.post(
                "/api/v1/servers",
                json={
                    "id": "bad-loopback",
                    "name": "Localhost Upstream",
                    "transport": "streamable_http",
                    "url": "http://127.0.0.1:8999/mcp",
                },
                headers={"X-API-Key": ADMIN_KEY},
            )
            assert res2.status_code == 400
            assert "loopback" in res2.json()["detail"].lower()

            # 3. Disallowed scheme
            res3 = await client.post(
                "/api/v1/servers",
                json={
                    "id": "bad-scheme",
                    "name": "FTP Upstream",
                    "transport": "streamable_http",
                    "url": "ftp://example.com/mcp",
                },
                headers={"X-API-Key": ADMIN_KEY},
            )
            assert res3.status_code == 400
            assert "disallowed url scheme" in res3.json()["detail"].lower()


@pytest.mark.asyncio
async def test_reject_sse_transport_in_phase_5b(http_gateway_env):
    """Verify that SSE transport is explicitly rejected in Phase 5B."""
    db_url = http_gateway_env["db_url"]
    engine = get_engine(db_url)
    await init_db(engine)

    reg = ServerRegistry()
    mgr = MCPClientManager(registry=reg)
    app = create_app(registry=reg, client_manager=mgr)

    async with lifespan(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
            res = await client.post(
                "/api/v1/servers",
                json={
                    "id": "sse-test",
                    "name": "SSE Upstream",
                    "transport": "sse",
                    "url": "http://example.com/sse",
                },
                headers={"X-API-Key": ADMIN_KEY},
            )
            assert res.status_code == 400
            assert "sse" in res.json()["detail"].lower()
            assert "not supported" in res.json()["detail"].lower()


@pytest.mark.asyncio
async def test_streamable_http_unreachable_endpoint_fault_isolation(http_gateway_env):
    """Verify connecting to an unreachable streamable HTTP server fails gracefully."""
    db_url = http_gateway_env["db_url"]
    engine = get_engine(db_url)
    await init_db(engine)

    reg = ServerRegistry()
    mgr = MCPClientManager(registry=reg)
    app = create_app(registry=reg, client_manager=mgr)

    async with lifespan(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
            # Pick a free port that is NOT listening
            dead_port = find_free_port()
            dead_url = f"http://127.0.0.1:{dead_port}/mcp"

            # Register server
            reg_res = await client.post(
                "/api/v1/servers",
                json={
                    "id": "dead-http",
                    "name": "Dead HTTP Upstream",
                    "transport": "streamable_http",
                    "url": dead_url,
                    "enabled": True,
                },
                headers={"X-API-Key": ADMIN_KEY},
            )
            assert reg_res.status_code == 201

            # Attempt connection
            conn_res = await client.post(
                "/api/v1/servers/dead-http/connect",
                headers={"X-API-Key": OPERATOR_KEY},
            )
            assert conn_res.status_code == 502

            # Verify server status in registry is FAILED
            srv_res = await client.get("/api/v1/servers/dead-http", headers={"X-API-Key": READONLY_KEY})
            assert srv_res.status_code == 200
            srv_info = srv_res.json()["server"]
            assert srv_info["status"] == "FAILED"
            assert srv_info["tool_count"] == 0

            # Gateway itself remains healthy
            health_res = await client.get("/health/live")
            assert health_res.status_code == 200
            assert health_res.json()["status"] == "alive"

