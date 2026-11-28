"""Unit tests for persistent upstream MCP server configuration API endpoints and governance."""
from __future__ import annotations

import os
from pathlib import Path
import sys
import tempfile
import pytest
from httpx import ASGITransport, AsyncClient
from sqlmodel import select

from toolbridge.api.app import create_app
from toolbridge.client.manager import MCPClientManager
from toolbridge.client.registry import ServerRegistry
from toolbridge.db.session import dispose_engine, get_engine, get_session, init_db
from toolbridge.models.audit import AuditLogRecord
from toolbridge.models.server import UpstreamServerConfig

ADMIN_KEY = "tb_adm_test_persistent_key_32chars_long_123"
OPERATOR_KEY = "tb_opr_test_persistent_key_32chars_long_123"
READONLY_KEY = "tb_ro_test_persistent_key_32chars_long_123"


@pytest.fixture
async def api_env():
    """Setup isolated environment and test client."""
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "test_api_servers.db"
        db_url = f"sqlite+aiosqlite:///{db_path}"

        old_env = {
            "TOOLBRIDGE_ADMIN_KEY": os.environ.get("TOOLBRIDGE_ADMIN_KEY"),
            "TOOLBRIDGE_OPERATOR_KEY": os.environ.get("TOOLBRIDGE_OPERATOR_KEY"),
            "TOOLBRIDGE_READONLY_KEY": os.environ.get("TOOLBRIDGE_READONLY_KEY"),
            "TOOLBRIDGE_ALLOW_DYNAMIC_SERVERS": os.environ.get("TOOLBRIDGE_ALLOW_DYNAMIC_SERVERS"),
            "TOOLBRIDGE_SQLITE_URL": os.environ.get("TOOLBRIDGE_SQLITE_URL"),
        }

        os.environ["TOOLBRIDGE_ADMIN_KEY"] = ADMIN_KEY
        os.environ["TOOLBRIDGE_OPERATOR_KEY"] = OPERATOR_KEY
        os.environ["TOOLBRIDGE_READONLY_KEY"] = READONLY_KEY
        os.environ["TOOLBRIDGE_ALLOW_DYNAMIC_SERVERS"] = "true"
        os.environ["TOOLBRIDGE_SQLITE_URL"] = db_url

        engine = get_engine(db_url)
        await init_db(engine)

        reg = ServerRegistry()
        mgr = MCPClientManager(registry=reg)
        app = create_app(registry=reg, client_manager=mgr)

        async with AsyncClient(
            transport=ASGITransport(app=app),
            base_url="http://testserver",
        ) as client:
            yield client, engine, reg, mgr

        await dispose_engine()
        for k, v in old_env.items():
            if v is not None:
                os.environ[k] = v
            else:
                os.environ.pop(k, None)


@pytest.mark.asyncio
async def test_authentication_enforcement_on_servers(api_env):
    """Verify unauthenticated and bad key requests are strictly rejected with HTTP 401."""
    client, _, _, _ = api_env

    # 1. No key
    res = await client.get("/api/v1/servers")
    assert res.status_code == 401

    # 2. Bad key
    res = await client.get("/api/v1/servers", headers={"X-API-Key": "invalid_api_key_sample"})
    assert res.status_code == 401


@pytest.mark.asyncio
async def test_role_based_access_control(api_env):
    """Verify Readonly cannot modify, Operator cannot register/delete, Admin has full rights."""
    client, _, _, _ = api_env

    server_payload = {
        "id": "custom-db-server",
        "name": "Custom DB Server",
        "transport": "stdio",
        "command": sys.executable,
        "args": ["-m", "toolbridge.upstreams.filesystem.server"],
        "env": {"API_SECRET_TOKEN": "secret_abc12345"},
        "enabled": True,
    }

    # 1. Readonly user attempting to POST returns 403
    res_ro = await client.post("/api/v1/servers", json=server_payload, headers={"X-API-Key": READONLY_KEY})
    assert res_ro.status_code == 403
    assert "requires minimum role 'admin'" in res_ro.json()["detail"]

    # 2. Operator attempting to POST returns 403
    res_opr = await client.post("/api/v1/servers", json=server_payload, headers={"X-API-Key": OPERATOR_KEY})
    assert res_opr.status_code == 403

    # 3. Admin successfully registers server (201 Created)
    res_adm = await client.post("/api/v1/servers", json=server_payload, headers={"X-API-Key": ADMIN_KEY})
    assert res_adm.status_code == 201
    created = res_adm.json()
    assert created["message"] == "Server registered successfully"
    # Verify sensitive token is masked in the response
    assert created["server"]["config"]["env"]["API_SECRET_TOKEN"] == "[REDACTED]"


@pytest.mark.asyncio
async def test_server_crud_and_masking(api_env):
    """Verify GET, PUT, enable, disable, and DELETE lifecycle."""
    client, engine, reg, mgr = api_env

    server_payload = {
        "id": "lifecycle-srv",
        "name": "Lifecycle Test Server",
        "transport": "stdio",
        "command": sys.executable,
        "args": ["-m", "toolbridge.upstreams.filesystem.server"],
        "env": {"SECRET_TOKEN": "super_secret_value_123"},
        "enabled": True,
    }

    # Register
    res = await client.post("/api/v1/servers", json=server_payload, headers={"X-API-Key": ADMIN_KEY})
    assert res.status_code == 201

    # GET single server
    get_res = await client.get("/api/v1/servers/lifecycle-srv", headers={"X-API-Key": READONLY_KEY})
    assert get_res.status_code == 200
    srv_data = get_res.json()["server"]
    assert srv_data["config"]["id"] == "lifecycle-srv"
    assert srv_data["config"]["env"]["SECRET_TOKEN"] == "[REDACTED]"

    # PUT update
    update_payload = {
        "name": "Updated Lifecycle Server",
        "timeout_seconds": 60.0,
    }
    put_res = await client.put("/api/v1/servers/lifecycle-srv", json=update_payload, headers={"X-API-Key": ADMIN_KEY})
    assert put_res.status_code == 200
    assert put_res.json()["server"]["config"]["name"] == "Updated Lifecycle Server"
    assert put_res.json()["server"]["config"]["timeout_seconds"] == 60.0

    # Disable server (Operator allowed)
    dis_res = await client.post("/api/v1/servers/lifecycle-srv/disable", headers={"X-API-Key": OPERATOR_KEY})
    assert dis_res.status_code == 200
    assert "disabled successfully" in dis_res.json()["message"]

    # Enable server (Operator allowed)
    en_res = await client.post("/api/v1/servers/lifecycle-srv/enable", headers={"X-API-Key": OPERATOR_KEY})
    assert en_res.status_code == 200
    assert "enabled successfully" in en_res.json()["message"]

    # DELETE server
    del_res = await client.delete("/api/v1/servers/lifecycle-srv", headers={"X-API-Key": ADMIN_KEY})
    assert del_res.status_code == 200
    assert "unregistered successfully" in del_res.json()["message"]

    # Verify 404 after delete
    get_after = await client.get("/api/v1/servers/lifecycle-srv", headers={"X-API-Key": READONLY_KEY})
    assert get_after.status_code == 404


@pytest.mark.asyncio
async def test_input_validation(api_env):
    """Verify validation rules: unsupported transport, invalid ID, shell metacharacters."""
    client, _, _, _ = api_env

    # 1. Unsupported transport (sse or streamable_http)
    bad_transport = {
        "id": "bad-transport",
        "name": "Bad Transport Server",
        "transport": "sse",
        "command": sys.executable,
        "args": [],
    }
    res = await client.post("/api/v1/servers", json=bad_transport, headers={"X-API-Key": ADMIN_KEY})
    assert res.status_code == 400
    assert "not supported in Phase 5A" in res.json()["detail"]

    # 2. Server ID with double underscores
    bad_id = {
        "id": "bad__id",
        "name": "Bad ID Server",
        "transport": "stdio",
        "command": sys.executable,
        "args": [],
    }
    res = await client.post("/api/v1/servers", json=bad_id, headers={"X-API-Key": ADMIN_KEY})
    assert res.status_code == 400
    assert "cannot contain double underscores" in res.json()["detail"]

    # 3. Command with shell metacharacters
    bad_cmd = {
        "id": "bad-cmd",
        "name": "Bad Command Server",
        "transport": "stdio",
        "command": f"{sys.executable} && rm -rf /",
        "args": [],
    }
    res = await client.post("/api/v1/servers", json=bad_cmd, headers={"X-API-Key": ADMIN_KEY})
    assert res.status_code == 400
    assert "disallowed shell metacharacters" in res.json()["detail"]


@pytest.mark.asyncio
async def test_audit_logging_for_server_operations(api_env):
    """Verify all server configuration operations generate audit log records."""
    client, engine, _, _ = api_env

    server_payload = {
        "id": "audit-test-srv",
        "name": "Audit Test Server",
        "transport": "stdio",
        "command": sys.executable,
        "args": ["-m", "toolbridge.upstreams.filesystem.server"],
        "enabled": True,
    }

    # Register
    await client.post("/api/v1/servers", json=server_payload, headers={"X-API-Key": ADMIN_KEY})

    # Disable
    await client.post("/api/v1/servers/audit-test-srv/disable", headers={"X-API-Key": OPERATOR_KEY})

    # Delete
    await client.delete("/api/v1/servers/audit-test-srv", headers={"X-API-Key": ADMIN_KEY})

    # Query DB audit records
    async with get_session(engine) as session:
        statement = select(AuditLogRecord).where(AuditLogRecord.server_id == "audit-test-srv")
        result = await session.execute(statement)
        records = result.scalars().all()
        tool_names = [r.tool_name for r in records]
        assert "server_register" in tool_names
        assert "server_disable" in tool_names
        assert "server_unregister" in tool_names
