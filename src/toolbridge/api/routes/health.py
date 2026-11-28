"""Health check and lifecycle probe endpoints (Liveness & Readiness)."""
from __future__ import annotations

import time
from fastapi import APIRouter, Depends, status
from fastapi.responses import JSONResponse
from toolbridge import __version__
from toolbridge.api.dependencies import get_client_manager, get_registry
from toolbridge.client.manager import MCPClientManager
from toolbridge.client.registry import ServerRegistry
from toolbridge.db.session import check_database_health
from toolbridge.models.server import ServerStatus

router = APIRouter(tags=["Health"])
_BOOT_TIME = time.time()


@router.get("/health")
async def health_check(
    registry: ServerRegistry = Depends(get_registry),
    client_manager: MCPClientManager = Depends(get_client_manager),
):
    """Retrieve gateway operational health, uptime, and active upstream metrics (backward-compatible)."""
    servers = await registry.get_all_servers()
    connected_count = sum(1 for s in servers if s.status == ServerStatus.CONNECTED)
    tools = await registry.get_all_tools()

    return {
        "status": "healthy",
        "ok": True,
        "gateway": "ToolBridge Enterprise MCP Gateway",
        "version": __version__,
        "uptime_seconds": round(time.time() - _BOOT_TIME, 1),
        "total_servers": len(servers),
        "connected_servers": connected_count,
        "total_tools": len(tools),
    }


@router.get("/health/live")
async def liveness_probe():
    """Determine whether the API process is alive and responding.

    Fast, lightweight probe that never depends on upstream MCP connections or database.
    Returns HTTP 200 as long as the Python/FastAPI process is executing.
    """
    return {
        "status": "alive",
        "gateway": "ToolBridge Enterprise MCP Gateway",
        "version": __version__,
        "uptime_seconds": round(time.time() - _BOOT_TIME, 1),
    }


@router.get("/health/ready")
async def readiness_probe(
    registry: ServerRegistry = Depends(get_registry),
    client_manager: MCPClientManager = Depends(get_client_manager),
):
    """Determine whether ToolBridge is fully ready to serve tool requests.

    Checks:
    1. Database accessibility via check_database_health().
    2. ClientManager and Registry initialization.
    3. Upstream MCP server connection states.

    Returns HTTP 200 if readiness requirements are satisfied.
    Returns HTTP 503 if required dependencies are unavailable.
    """
    # 1. Check Database
    db_ok, db_msg = await check_database_health()

    # 2. Check Client Manager & Registry
    manager_ok = client_manager is not None and registry is not None

    # 3. Check Upstream Connections
    upstream_health = await client_manager.get_health_summary()
    total_cfg = upstream_health["total_configured"]
    connected = upstream_health["connected"]
    failed = upstream_health["failed"]

    # Distinguish between zero configured servers and configured but disconnected servers
    if total_cfg == 0:
        upstreams_ok = True
        upstream_status = "no_servers_configured"
    elif connected > 0:
        upstreams_ok = True
        upstream_status = "connected" if failed == 0 else "degraded"
    else:
        upstreams_ok = False
        upstream_status = "failed" if failed > 0 else "disconnected"

    overall_ready = db_ok and manager_ok and upstreams_ok

    payload = {
        "status": "ready" if overall_ready else "unready",
        "ready": overall_ready,
        "version": __version__,
        "uptime_seconds": round(time.time() - _BOOT_TIME, 1),
        "checks": {
            "database": {
                "healthy": db_ok,
                "status": "accessible" if db_ok else "inaccessible",
                "detail": db_msg,
            },
            "client_manager": {
                "healthy": manager_ok,
                "status": "initialized" if manager_ok else "uninitialized",
            },
            "upstreams": {
                "healthy": upstreams_ok,
                "status": upstream_status,
                "total_configured": total_cfg,
                "connected": connected,
                "connecting": upstream_health["connecting"],
                "disconnected": upstream_health["disconnected"],
                "failed": failed,
            },
        },
    }

    if not overall_ready:
        return JSONResponse(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, content=payload)

    return JSONResponse(status_code=status.HTTP_200_OK, content=payload)
