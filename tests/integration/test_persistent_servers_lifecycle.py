"""Integration tests for persistent upstream MCP server lifecycle, restart restoration, and fault isolation."""
from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import pytest
from httpx import ASGITransport, AsyncClient

from toolbridge.api.app import create_app, lifespan
from toolbridge.client.manager import MCPClientManager
from toolbridge.client.registry import ServerRegistry
from toolbridge.db.servers import get_server_entity, save_server_entity
from toolbridge.db.session import dispose_engine, get_engine, get_session, init_db
from toolbridge.models.audit import AuditLogRecord
from toolbridge.models.server import TransportType, UpstreamServerConfig

ADMIN_KEY = "tb_adm_test_lifecycle_key_32chars_long_123"
OPERATOR_KEY = "tb_opr_test_lifecycle_key_32chars_long_123"
READONLY_KEY = "tb_ro_test_lifecycle_key_32chars_long_123"


@pytest.fixture
async def lifecycle_env():
    """Create an isolated test directory and environment."""
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "test_lifecycle.db"
        db_url = f"sqlite+aiosqlite:///{db_path}"
        sandbox_dir = Path(tmpdir) / "sandbox"
        sandbox_dir.mkdir(parents=True, exist_ok=True)

        test_file = sandbox_dir / "lifecycle_sample.txt"
        test_file.write_text("Hello Persistent Lifecycle World!", encoding="utf-8")

        old_env = {
            "TOOLBRIDGE_ADMIN_KEY": os.environ.get("TOOLBRIDGE_ADMIN_KEY"),
            "TOOLBRIDGE_OPERATOR_KEY": os.environ.get("TOOLBRIDGE_OPERATOR_KEY"),
            "TOOLBRIDGE_READONLY_KEY": os.environ.get("TOOLBRIDGE_READONLY_KEY"),
            "TOOLBRIDGE_ALLOW_DYNAMIC_SERVERS": os.environ.get("TOOLBRIDGE_ALLOW_DYNAMIC_SERVERS"),
            "TOOLBRIDGE_SQLITE_URL": os.environ.get("TOOLBRIDGE_SQLITE_URL"),
            "FILESYSTEM_SANDBOX_ROOT": os.environ.get("FILESYSTEM_SANDBOX_ROOT"),
        }

        os.environ["TOOLBRIDGE_ADMIN_KEY"] = ADMIN_KEY
        os.environ["TOOLBRIDGE_OPERATOR_KEY"] = OPERATOR_KEY
        os.environ["TOOLBRIDGE_READONLY_KEY"] = READONLY_KEY
        os.environ["TOOLBRIDGE_ALLOW_DYNAMIC_SERVERS"] = "true"
        os.environ["TOOLBRIDGE_SQLITE_URL"] = db_url
        os.environ["FILESYSTEM_SANDBOX_ROOT"] = str(sandbox_dir)

        yield {
            "db_url": db_url,
            "sandbox_dir": sandbox_dir,
            "test_file": test_file,
        }

        await dispose_engine()

        for k, v in old_env.items():
            if v is not None:
                os.environ[k] = v
            else:
                os.environ.pop(k, None)


@pytest.mark.asyncio
async def test_startup_restores_enabled_servers_and_skips_disabled(lifecycle_env):
    """Verify enabled servers start on boot and disabled servers remain disconnected."""
    db_url = lifecycle_env["db_url"]
    sandbox_dir = lifecycle_env["sandbox_dir"]

    # 1. Pre-seed DB with one enabled and one disabled server
    engine = get_engine(db_url)
    await init_db(engine)

    async with get_session(engine) as session:
        # Enabled server
        enabled_cfg = UpstreamServerConfig(
            id="boot-enabled-fs",
            name="Boot Enabled FS",
            transport=TransportType.STDIO,
            command=sys.executable,
            args=["-m", "toolbridge.upstreams.filesystem.server"],
            env={"FILESYSTEM_SANDBOX_ROOT": str(sandbox_dir)},
            enabled=True,
        )
        await save_server_entity(session, enabled_cfg)

        # Disabled server
        disabled_cfg = UpstreamServerConfig(
            id="boot-disabled-srv",
            name="Boot Disabled Server",
            transport=TransportType.STDIO,
            command=sys.executable,
            args=["-m", "toolbridge.upstreams.filesystem.server"],
            enabled=False,
        )
        await save_server_entity(session, disabled_cfg)

    # 2. Boot ToolBridge application via lifespan
    reg = ServerRegistry()
    mgr = MCPClientManager(registry=reg)
    app = create_app(registry=reg, client_manager=mgr)

    async with lifespan(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
            # Check server statuses
            res = await client.get("/api/v1/servers", headers={"X-API-Key": READONLY_KEY})
            assert res.status_code == 200
            servers = res.json()["servers"]
            status_by_id = {s["config"]["id"]: s["status"] for s in servers}

            # Enabled server must be CONNECTED
            assert status_by_id.get("boot-enabled-fs") == "CONNECTED"

            # Disabled server must remain DISCONNECTED
            assert status_by_id.get("boot-disabled-srv") == "DISCONNECTED"

            # Enabled server tools must be registered
            tools_res = await client.get("/api/v1/tools", headers={"X-API-Key": READONLY_KEY})
            assert tools_res.status_code == 200
            tool_names = [t["namespaced_name"] for t in tools_res.json()["tools"]]
            assert "boot-enabled-fs__list_directory" in tool_names

            # Disabled server tools must not be present
            disabled_tools = [t for t in tool_names if t.startswith("boot-disabled-srv")]
            assert len(disabled_tools) == 0


@pytest.mark.asyncio
async def test_failing_server_does_not_crash_gateway(lifecycle_env):
    """Verify if an upstream server fails to start, the gateway and other upstreams remain operational."""
    db_url = lifecycle_env["db_url"]
    sandbox_dir = lifecycle_env["sandbox_dir"]

    engine = get_engine(db_url)
    await init_db(engine)

    async with get_session(engine) as session:
        # Healthy server
        good_cfg = UpstreamServerConfig(
            id="healthy-fs",
            name="Healthy FS",
            transport=TransportType.STDIO,
            command=sys.executable,
            args=["-m", "toolbridge.upstreams.filesystem.server"],
            env={"FILESYSTEM_SANDBOX_ROOT": str(sandbox_dir)},
            enabled=True,
        )
        await save_server_entity(session, good_cfg)

        # Broken server: invalid command arguments that fail startup handshake
        broken_cfg = UpstreamServerConfig(
            id="broken-server",
            name="Broken Server",
            transport=TransportType.STDIO,
            command=sys.executable,
            args=["-m", "toolbridge.upstreams.does_not_exist_xyz"],
            enabled=True,
            timeout_seconds=2.0,
        )
        await save_server_entity(session, broken_cfg)

    reg = ServerRegistry()
    mgr = MCPClientManager(registry=reg)
    app = create_app(registry=reg, client_manager=mgr)

    async with lifespan(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
            # Liveness must return 200 alive
            live_res = await client.get("/health/live")
            assert live_res.status_code == 200
            assert live_res.json()["status"] == "alive"

            # Ready probe reports status accurately without crashing
            ready_res = await client.get("/health/ready")
            assert ready_res.status_code in (200, 503)

            # Servers endpoint confirms healthy server is CONNECTED and broken server is FAILED
            srv_res = await client.get("/api/v1/servers", headers={"X-API-Key": READONLY_KEY})
            assert srv_res.status_code == 200
            servers = srv_res.json()["servers"]
            status_map = {s["config"]["id"]: s["status"] for s in servers}
            assert status_map.get("healthy-fs") == "CONNECTED"
            assert status_map.get("broken-server") in ("FAILED", "DISCONNECTED")

            # Healthy server's tools can still be executed
            invoke_res = await client.post(
                "/api/v1/tools/invoke",
                headers={"X-API-Key": OPERATOR_KEY},
                json={"tool_name": "healthy-fs__list_directory", "arguments": {"path": "."}},
            )
            assert invoke_res.status_code == 200
            assert "result" in invoke_res.json()


@pytest.mark.asyncio
async def test_full_restart_persistence_and_invocation(lifecycle_env):
    """Full end-to-end restart verification: register real upstream -> restart -> verify tools and audit."""
    db_url = lifecycle_env["db_url"]
    sandbox_dir = lifecycle_env["sandbox_dir"]
    test_file = lifecycle_env["test_file"]

    # --- SESSION 1: Start Gateway and dynamically register new server ---
    engine = get_engine(db_url)
    await init_db(engine)

    reg1 = ServerRegistry()
    mgr1 = MCPClientManager(registry=reg1)
    app1 = create_app(registry=reg1, client_manager=mgr1)

    async with lifespan(app1):
        async with AsyncClient(transport=ASGITransport(app=app1), base_url="http://testserver") as client1:
            # Register a new upstream server
            payload = {
                "id": "e2e-persistent-fs",
                "name": "E2E Persistent Filesystem",
                "transport": "stdio",
                "command": sys.executable,
                "args": ["-m", "toolbridge.upstreams.filesystem.server"],
                "env": {"FILESYSTEM_SANDBOX_ROOT": str(sandbox_dir)},
                "enabled": True,
            }
            reg_res = await client1.post("/api/v1/servers", json=payload, headers={"X-API-Key": ADMIN_KEY})
            assert reg_res.status_code == 201

            # Connect it
            conn_res = await client1.post("/api/v1/servers/e2e-persistent-fs/connect", headers={"X-API-Key": OPERATOR_KEY})
            assert conn_res.status_code == 200

            # Invoke tool
            inv_res = await client1.post(
                "/api/v1/tools/invoke",
                headers={"X-API-Key": OPERATOR_KEY},
                json={"tool_name": "e2e-persistent-fs__read_file", "arguments": {"path": test_file.name}},
            )
            assert inv_res.status_code == 200
            assert "Hello Persistent Lifecycle World!" in inv_res.json()["result"]

    # --- SESSION 2: Brand new process / restart ---
    # Re-initialize clean in-memory registry and client manager, pointing to same SQLite database
    reg2 = ServerRegistry()
    mgr2 = MCPClientManager(registry=reg2)
    app2 = create_app(registry=reg2, client_manager=mgr2)

    async with lifespan(app2):
        async with AsyncClient(transport=ASGITransport(app=app2), base_url="http://testserver") as client2:
            # Verify server was automatically restored on boot
            srv_res = await client2.get("/api/v1/servers/e2e-persistent-fs", headers={"X-API-Key": READONLY_KEY})
            assert srv_res.status_code == 200
            srv_data = srv_res.json()["server"]
            assert srv_data["config"]["id"] == "e2e-persistent-fs"
            assert srv_data["status"] == "CONNECTED"

            # Verify tools were rediscovered
            tool_res = await client2.get("/api/v1/tools", headers={"X-API-Key": READONLY_KEY})
            assert tool_res.status_code == 200
            tools = [t["namespaced_name"] for t in tool_res.json()["tools"]]
            assert "e2e-persistent-fs__read_file" in tools

            # Invoke tool on the restored server
            inv_res2 = await client2.post(
                "/api/v1/tools/invoke",
                headers={"X-API-Key": OPERATOR_KEY},
                json={"tool_name": "e2e-persistent-fs__read_file", "arguments": {"path": test_file.name}},
            )
            assert inv_res2.status_code == 200
            assert "Hello Persistent Lifecycle World!" in inv_res2.json()["result"]

    # Verify audit records in DB
    fresh_engine = get_engine(db_url)
    async with get_session(fresh_engine) as session:
        from sqlmodel import select
        stmt = select(AuditLogRecord).where(AuditLogRecord.tool_name == "e2e-persistent-fs__read_file")
        result = await session.execute(stmt)
        records = result.scalars().all()
        # Should have at least 2 invocations (1 from session 1, 1 from session 2)
        assert len(records) >= 2
        for r in records:
            assert r.status == "SUCCESS"
            assert r.server_id == "e2e-persistent-fs"
