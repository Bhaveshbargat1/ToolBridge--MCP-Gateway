"""Integration tests for Liveness (/health/live) and Readiness (/health/ready) probes."""
from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import patch
import pytest
from httpx import ASGITransport, AsyncClient

from toolbridge.api.app import create_app
from toolbridge.client.manager import MCPClientManager
from toolbridge.client.registry import ServerRegistry
from toolbridge.db.session import dispose_engine, init_db
from toolbridge.models.server import ServerStatus, TransportType, UpstreamServerConfig

ADMIN_KEY = "test_phase3_admin_key_32_characters_long_abcdef123"
OPERATOR_KEY = "test_phase3_operator_key_32_characters_long_456789"
READONLY_KEY = "test_phase3_readonly_key_32_characters_long_987654"


@pytest.fixture(autouse=True)
def setup_test_keys(monkeypatch):
    monkeypatch.setenv("TOOLBRIDGE_ADMIN_KEY", ADMIN_KEY)
    monkeypatch.setenv("TOOLBRIDGE_OPERATOR_KEY", OPERATOR_KEY)
    monkeypatch.setenv("TOOLBRIDGE_READONLY_KEY", READONLY_KEY)


# ==============================================================================
# 1. Liveness Probe (/health/live)
# ==============================================================================

@pytest.mark.integration
@pytest.mark.asyncio
async def test_liveness_endpoint_returns_200_alive() -> None:
    """Verify GET /health/live returns HTTP 200 with status=alive and version."""
    app = create_app()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.get("/health/live")
        assert res.status_code == 200
        data = res.json()
        assert data["status"] == "alive"
        assert "version" in data
        assert "uptime_seconds" in data


@pytest.mark.integration
@pytest.mark.asyncio
async def test_liveness_remains_healthy_with_zero_upstreams_and_no_db() -> None:
    """Verify /health/live does not depend on database or upstreams and never fails."""
    registry = ServerRegistry()
    manager = MCPClientManager(registry=registry)
    app = create_app(registry=registry, client_manager=manager)
    transport = ASGITransport(app=app)

    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.get("/health/live")
        assert res.status_code == 200
        assert res.json()["status"] == "alive"


# ==============================================================================
# 2. Readiness Probe (/health/ready)
# ==============================================================================

@pytest.mark.integration
@pytest.mark.asyncio
async def test_readiness_distinguishes_zero_configured_upstreams(tmp_path: Path, monkeypatch) -> None:
    """Verify /health/ready returns 200 with 'no_servers_configured' when 0 upstreams exist."""
    db_file = tmp_path / "ready_zero.db"
    monkeypatch.setenv("TOOLBRIDGE_SQLITE_URL", f"sqlite+aiosqlite:///{db_file}")
    await init_db()

    registry = ServerRegistry()
    manager = MCPClientManager(registry=registry)
    app = create_app(registry=registry, client_manager=manager)
    transport = ASGITransport(app=app)

    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.get("/health/ready")
        assert res.status_code == 200
        data = res.json()
        assert data["status"] == "ready"
        assert data["ready"] is True
        assert data["checks"]["database"]["healthy"] is True
        assert data["checks"]["upstreams"]["status"] == "no_servers_configured"
        assert data["checks"]["upstreams"]["total_configured"] == 0

    await dispose_engine()


@pytest.mark.integration
@pytest.mark.asyncio
async def test_readiness_returns_503_when_configured_upstreams_disconnected(tmp_path: Path, monkeypatch) -> None:
    """Verify /health/ready returns 503 when upstreams are configured but none are connected."""
    db_file = tmp_path / "ready_disc.db"
    monkeypatch.setenv("TOOLBRIDGE_SQLITE_URL", f"sqlite+aiosqlite:///{db_file}")
    await init_db()

    registry = ServerRegistry()
    # Register an enabled server that is currently disconnected
    await registry.register_server(
        UpstreamServerConfig(
            id="test_server",
            name="Test Server",
            transport=TransportType.STDIO,
            command="python",
            args=["-m", "nonexistent"],
        )
    )

    manager = MCPClientManager(registry=registry)
    app = create_app(registry=registry, client_manager=manager)
    transport = ASGITransport(app=app)

    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.get("/health/ready")
        assert res.status_code == 503
        data = res.json()
        assert data["status"] == "unready"
        assert data["ready"] is False
        assert data["checks"]["upstreams"]["healthy"] is False
        assert data["checks"]["upstreams"]["connected"] == 0
        assert data["checks"]["upstreams"]["total_configured"] == 1

    await dispose_engine()


@pytest.mark.integration
@pytest.mark.asyncio
async def test_readiness_returns_503_when_database_fails(tmp_path: Path, monkeypatch) -> None:
    """Verify /health/ready returns 503 when the database check fails."""
    registry = ServerRegistry()
    manager = MCPClientManager(registry=registry)
    app = create_app(registry=registry, client_manager=manager)
    transport = ASGITransport(app=app)

    # Patch check_database_health to simulate DB outage
    with patch("toolbridge.api.routes.health.check_database_health") as mock_db_health:
        mock_db_health.return_value = (False, "Database inaccessible: OperationalError")

        async with AsyncClient(transport=transport, base_url="http://test") as client:
            res = await client.get("/health/ready")
            assert res.status_code == 503
            data = res.json()
            assert data["status"] == "unready"
            assert data["checks"]["database"]["healthy"] is False
            assert "OperationalError" in data["checks"]["database"]["detail"]


@pytest.mark.integration
@pytest.mark.asyncio
async def test_readiness_healthy_when_upstreams_and_db_ready(tmp_path: Path, monkeypatch) -> None:
    """Verify /health/ready returns 200 when DB is accessible and at least one upstream is connected."""
    db_file = tmp_path / "ready_ok.db"
    monkeypatch.setenv("TOOLBRIDGE_SQLITE_URL", f"sqlite+aiosqlite:///{db_file}")
    await init_db()

    registry = ServerRegistry()
    s = await registry.register_server(
        UpstreamServerConfig(
            id="connected_server",
            name="Connected Server",
            transport=TransportType.STDIO,
            command="python",
        )
    )
    await registry.update_status(s.config.id, ServerStatus.CONNECTED)

    manager = MCPClientManager(registry=registry)
    # Mock health summary to report connected
    with patch.object(
        manager,
        "get_health_summary",
        return_value={
            "total_configured": 1,
            "connected": 1,
            "connecting": 0,
            "disconnected": 0,
            "failed": 0,
            "servers": {},
        },
    ):
        app = create_app(registry=registry, client_manager=manager)
        transport = ASGITransport(app=app)

        async with AsyncClient(transport=transport, base_url="http://test") as client:
            res = await client.get("/health/ready")
            assert res.status_code == 200
            data = res.json()
            assert data["status"] == "ready"
            assert data["ready"] is True
            assert data["checks"]["database"]["healthy"] is True
            assert data["checks"]["upstreams"]["healthy"] is True
            assert data["checks"]["upstreams"]["connected"] == 1

    await dispose_engine()


# ==============================================================================
# 3. Upstream Lifecycle & Duplicate Prevention Tests
# ==============================================================================

@pytest.mark.integration
@pytest.mark.asyncio
async def test_upstream_reconnect_does_not_create_duplicate_workers() -> None:
    """Verify reconnecting to an upstream server terminates previous worker task."""
    registry = ServerRegistry()
    await registry.register_server(
        UpstreamServerConfig(
            id="dup_test",
            name="Dup Test Server",
            transport=TransportType.STDIO,
            command="python",
            args=["-c", "import time; time.sleep(10)"],
            timeout_seconds=0.5,
        )
    )

    manager = MCPClientManager(registry=registry)

    # Attempt connect (will time out quickly)
    await manager.connect_server("dup_test")
    first_worker = manager._workers.get("dup_test")

    # Reconnect immediately
    await manager.connect_server("dup_test")
    second_worker = manager._workers.get("dup_test")

    if first_worker is not None and second_worker is not None:
        # If tasks were created, the second worker task must be distinct and first finished
        assert first_worker.task.done()

    # Disconnect cleanly
    await manager.disconnect_server("dup_test")
    assert "dup_test" not in manager._workers


# ==============================================================================
# 4. Backward Compatibility (/health)
# ==============================================================================

@pytest.mark.integration
@pytest.mark.asyncio
async def test_backward_compatible_health_endpoint() -> None:
    """Verify legacy /health endpoint returns HTTP 200 and expected schema."""
    app = create_app()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        res = await client.get("/health")
        assert res.status_code == 200
        data = res.json()
        assert data["status"] == "healthy"
        assert data["ok"] is True
        assert "version" in data
        assert "uptime_seconds" in data
        assert "total_servers" in data
        assert "connected_servers" in data
