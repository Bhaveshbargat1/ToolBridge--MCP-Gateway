"""Upstream Server Management endpoints with persistent SQLModel backing."""
from __future__ import annotations

import logging
import os
import re
import sys
from typing import Any, Final
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field as PydanticField
from sqlalchemy.ext.asyncio import AsyncSession

from toolbridge.api.auth import AuthenticatedUser, require_role
from toolbridge.api.dependencies import get_client_manager, get_registry
from toolbridge.client.manager import MCPClientManager
from toolbridge.client.registry import ServerRegistry
from toolbridge.db.servers import (
    delete_server_entity,
    get_all_server_entities,
    get_server_entity,
    save_server_entity,
    set_server_enabled_status,
)
from toolbridge.db.session import get_db_session
from toolbridge.models.server import (
    ServerStatus,
    TransportType,
    UpstreamServerConfig,
    UpstreamServerInfo,
    UserRole,
)
from toolbridge.security.audit_service import AuditService
from toolbridge.security.crypto import is_sensitive_key
from toolbridge.security.ssrf import SSRFProtectionError, validate_endpoint_url

logger = logging.getLogger("toolbridge.api.servers")

router = APIRouter(prefix="/api/v1/servers", tags=["Servers"])

PRECONFIGURED_SERVERS: Final[set[str]] = {"filesystem", "postgres", "github"}
SHELL_METACHARS: Final[set[str]] = {"&", "|", ";", "$", ">", "<", "`", "\n", "\r"}
DISALLOWED_EVAL_FLAGS: Final[set[str]] = {"-c", "-e", "--eval", "/c", "-r"}


class UpstreamServerUpdate(BaseModel):
    """Payload for updating an existing upstream server configuration."""
    name: str | None = PydanticField(default=None, description="Human-readable server name")
    transport: TransportType | None = PydanticField(default=None, description="Transport type")
    command: str | None = PydanticField(default=None, description="Executable command for stdio")
    args: list[str] | None = PydanticField(default=None, description="Command arguments")
    env: dict[str, str] | None = PydanticField(default=None, description="Environment variables")
    url: str | None = PydanticField(default=None, description="URL endpoint")
    enabled: bool | None = PydanticField(default=None, description="Enable or disable server")
    timeout_seconds: float | None = PydanticField(default=None, description="Invocation timeout")


def is_dynamic_servers_allowed() -> bool:
    """Check if dynamic upstream server registration is enabled via environment."""
    return os.environ.get("TOOLBRIDGE_ALLOW_DYNAMIC_SERVERS", "false").strip().lower() in ("true", "1", "yes")


def get_allowed_commands() -> set[str]:
    """Retrieve allowlist of executable paths permitted for upstream servers."""
    env_allowed = os.environ.get("TOOLBRIDGE_ALLOWED_COMMANDS", "")
    if env_allowed.strip():
        return {os.path.abspath(c.strip()) for c in env_allowed.split(",") if c.strip()}
    return {os.path.abspath(sys.executable)}


def sanitize_server_config(config: UpstreamServerConfig) -> dict[str, Any]:
    """Mask sensitive environment variables before public exposure."""
    raw = config.model_dump()
    raw["env"] = {
        k: ("[REDACTED]" if is_sensitive_key(k) else v)
        for k, v in raw.get("env", {}).items()
    }
    return raw


def sanitize_server_info(info: UpstreamServerInfo) -> dict[str, Any]:
    """Produce non-sensitive dictionary representation of server runtime info."""
    return {
        "config": sanitize_server_config(info.config),
        "status": info.status.value if hasattr(info.status, "value") else str(info.status),
        "connected_at": info.connected_at.isoformat() if info.connected_at else None,
        "last_error": info.last_error,
        "tool_count": info.tool_count,
    }


def validate_server_config(config: UpstreamServerConfig) -> None:
    """Validate server configuration against command injection, shell metacharacters, and bad identifiers."""
    if config.transport == TransportType.SSE:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Transport 'sse' is not supported in Phase 5B.",
        )
    if config.transport not in (TransportType.STDIO, TransportType.STREAMABLE_HTTP):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Transport type '{config.transport}' is not supported. Supported transports: 'stdio', 'streamable_http'.",
        )

    # Forbid '__' in server ID and validate identifier
    if "__" in config.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Server ID '{config.id}' cannot contain double underscores ('__').",
        )
    if not re.match(r"^[a-zA-Z0-9_-]{1,64}$", config.id):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Server ID '{config.id}' must match pattern ^[a-zA-Z0-9_-]{{1,64}}$.",
        )

    if config.transport == TransportType.STREAMABLE_HTTP:
        if not config.url:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Endpoint URL is required for streamable_http transport.",
            )
        try:
            validate_endpoint_url(config.url)
        except SSRFProtectionError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid or disallowed endpoint URL: {exc}",
            )
    elif config.transport == TransportType.STDIO:
        if not config.command:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Command is required for stdio transport.",
            )
        # Check shell metacharacters in command
        if any(ch in config.command for ch in SHELL_METACHARS):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Command contains disallowed shell metacharacters.",
            )

        # Check allowed commands whitelist
        cmd_path = os.path.abspath(config.command)
        allowed = get_allowed_commands()
        if cmd_path not in allowed:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Command '{config.command}' is not in the allowed commands whitelist.",
            )

    for arg in config.args:
        if any(ch in arg for ch in SHELL_METACHARS):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Argument '{arg}' contains disallowed shell metacharacters.",
            )
        arg_lower = arg.strip().lower()
        if arg_lower in DISALLOWED_EVAL_FLAGS or any(arg_lower.startswith(f + "=") for f in DISALLOWED_EVAL_FLAGS):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Disallowed interpreter evaluation flag '{arg}' in arguments.",
            )


@router.get("")
async def list_servers(
    registry: ServerRegistry = Depends(get_registry),
    session: AsyncSession = Depends(get_db_session),
    user: AuthenticatedUser = Depends(require_role(UserRole.READONLY)),
):
    """List all registered upstream servers and their runtime statuses (credentials masked)."""
    # Sync with DB entities to ensure full visibility
    db_entities = await get_all_server_entities(session)
    for entity in db_entities:
        existing = await registry.get_server(entity.id)
        if not existing:
            await registry.register_server(entity.to_config())

    servers = await registry.get_all_servers()
    sanitized = [sanitize_server_info(s) for s in servers]
    return {"total": len(sanitized), "servers": sanitized}


@router.get("/{server_id}")
async def get_server(
    server_id: str,
    registry: ServerRegistry = Depends(get_registry),
    session: AsyncSession = Depends(get_db_session),
    user: AuthenticatedUser = Depends(require_role(UserRole.READONLY)),
):
    """Retrieve non-sensitive configuration and status for a single upstream server."""
    server_info = await registry.get_server(server_id)
    if not server_info:
        # Check database
        entity = await get_server_entity(session, server_id)
        if not entity:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Server '{server_id}' not found.",
            )
        server_info = await registry.register_server(entity.to_config())

    return {"server": sanitize_server_info(server_info)}


@router.post("", status_code=status.HTTP_201_CREATED)
async def register_server(
    config: UpstreamServerConfig,
    registry: ServerRegistry = Depends(get_registry),
    session: AsyncSession = Depends(get_db_session),
    user: AuthenticatedUser = Depends(require_role(UserRole.ADMIN)),
):
    """Register a new upstream MCP server configuration (Admin only, persistently stored)."""
    if not is_dynamic_servers_allowed():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Dynamic server registration is disabled by policy (TOOLBRIDGE_ALLOW_DYNAMIC_SERVERS=false).",
        )

    validate_server_config(config)

    # Check for duplicate
    existing_reg = await registry.get_server(config.id)
    existing_db = await get_server_entity(session, config.id)
    if existing_reg or existing_db:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Server with ID '{config.id}' already exists.",
        )

    # Persist in SQLite
    await save_server_entity(session, config)

    # Register in in-memory registry
    server_info = await registry.register_server(config)

    # Audit log
    await AuditService.log_invocation(
        session=session,
        tool_name="server_register",
        server_id=config.id,
        arguments={"id": config.id, "name": config.name, "transport": config.transport.value},
        caller_id=user.caller_id,
        caller_role=user.role.value,
        status="SUCCESS",
        response_summary=f"Registered persistent upstream server '{config.id}'",
    )

    return {"message": "Server registered successfully", "server": sanitize_server_info(server_info)}


@router.put("/{server_id}")
async def update_server(
    server_id: str,
    update: UpstreamServerUpdate,
    registry: ServerRegistry = Depends(get_registry),
    client_manager: MCPClientManager = Depends(get_client_manager),
    session: AsyncSession = Depends(get_db_session),
    user: AuthenticatedUser = Depends(require_role(UserRole.ADMIN)),
):
    """Update an existing upstream MCP server configuration (Admin only)."""
    if not is_dynamic_servers_allowed() and server_id not in PRECONFIGURED_SERVERS:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Dynamic server modification is disabled by policy.",
        )

    entity = await get_server_entity(session, server_id)
    reg_server = await registry.get_server(server_id)
    if not entity and not reg_server:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Server '{server_id}' not found.",
        )

    # Merge configuration
    current_cfg = entity.to_config() if entity else reg_server.config
    new_cfg = UpstreamServerConfig(
        id=server_id,
        name=update.name if update.name is not None else current_cfg.name,
        transport=update.transport if update.transport is not None else current_cfg.transport,
        command=update.command if update.command is not None else current_cfg.command,
        args=update.args if update.args is not None else current_cfg.args,
        env=update.env if update.env is not None else current_cfg.env,
        url=update.url if update.url is not None else current_cfg.url,
        enabled=update.enabled if update.enabled is not None else current_cfg.enabled,
        timeout_seconds=update.timeout_seconds if update.timeout_seconds is not None else current_cfg.timeout_seconds,
    )

    validate_server_config(new_cfg)

    # Save to DB
    await save_server_entity(session, new_cfg)

    # Update in registry
    server_info = await registry.register_server(new_cfg)

    # Manage connection state if enabled status changed
    if reg_server and reg_server.status == ServerStatus.CONNECTED:
        if not new_cfg.enabled:
            await client_manager.disconnect_server(server_id)
        else:
            # Reconnect to apply modified arguments/environment
            await client_manager.connect_server(server_id)

    # Audit log
    await AuditService.log_invocation(
        session=session,
        tool_name="server_update",
        server_id=server_id,
        arguments={"id": server_id, "updated_fields": list(update.model_dump(exclude_unset=True).keys())},
        caller_id=user.caller_id,
        caller_role=user.role.value,
        status="SUCCESS",
        response_summary=f"Updated persistent upstream server '{server_id}'",
    )

    return {"message": "Server updated successfully", "server": sanitize_server_info(server_info)}


@router.post("/{server_id}/enable")
async def enable_server(
    server_id: str,
    registry: ServerRegistry = Depends(get_registry),
    client_manager: MCPClientManager = Depends(get_client_manager),
    session: AsyncSession = Depends(get_db_session),
    user: AuthenticatedUser = Depends(require_role(UserRole.OPERATOR)),
):
    """Enable a configured upstream server and initiate connection (Operator/Admin)."""
    entity = await get_server_entity(session, server_id)
    reg_server = await registry.get_server(server_id)
    if not entity and not reg_server:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Server '{server_id}' not found.",
        )

    # Persist enabled state in DB
    await set_server_enabled_status(session, server_id, True)

    # Update in registry
    if reg_server:
        reg_server.config.enabled = True
    elif entity:
        cfg = entity.to_config()
        cfg.enabled = True
        await registry.register_server(cfg)

    # Connect server
    connect_success = await client_manager.connect_server(server_id)

    # Audit log
    await AuditService.log_invocation(
        session=session,
        tool_name="server_enable",
        server_id=server_id,
        arguments={"id": server_id},
        caller_id=user.caller_id,
        caller_role=user.role.value,
        status="SUCCESS" if connect_success else "WARNING",
        response_summary=f"Enabled server '{server_id}' (connected={connect_success})",
    )

    updated_info = await registry.get_server(server_id)
    return {
        "message": f"Server '{server_id}' enabled successfully.",
        "connected": connect_success,
        "server": sanitize_server_info(updated_info) if updated_info else None,
    }


@router.post("/{server_id}/disable")
async def disable_server(
    server_id: str,
    registry: ServerRegistry = Depends(get_registry),
    client_manager: MCPClientManager = Depends(get_client_manager),
    session: AsyncSession = Depends(get_db_session),
    user: AuthenticatedUser = Depends(require_role(UserRole.OPERATOR)),
):
    """Disable a configured upstream server and terminate connection (Operator/Admin)."""
    entity = await get_server_entity(session, server_id)
    reg_server = await registry.get_server(server_id)
    if not entity and not reg_server:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Server '{server_id}' not found.",
        )

    # Persist disabled state in DB
    await set_server_enabled_status(session, server_id, False)

    # Disconnect active worker and clear registered tools
    await client_manager.disconnect_server(server_id)
    await registry.clear_server_tools(server_id)

    if reg_server:
        reg_server.config.enabled = False
        reg_server.status = ServerStatus.DISCONNECTED

    # Audit log
    await AuditService.log_invocation(
        session=session,
        tool_name="server_disable",
        server_id=server_id,
        arguments={"id": server_id},
        caller_id=user.caller_id,
        caller_role=user.role.value,
        status="SUCCESS",
        response_summary=f"Disabled and disconnected server '{server_id}'",
    )

    updated_info = await registry.get_server(server_id)
    return {
        "message": f"Server '{server_id}' disabled successfully.",
        "server": sanitize_server_info(updated_info) if updated_info else None,
    }


@router.delete("/{server_id}")
async def unregister_server(
    server_id: str,
    registry: ServerRegistry = Depends(get_registry),
    client_manager: MCPClientManager = Depends(get_client_manager),
    session: AsyncSession = Depends(get_db_session),
    user: AuthenticatedUser = Depends(require_role(UserRole.ADMIN)),
):
    """Disconnect and permanently unregister an upstream server (Admin only)."""
    if not is_dynamic_servers_allowed() and server_id not in PRECONFIGURED_SERVERS:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Dynamic server unregistration is disabled by policy.",
        )

    # Disconnect active worker
    await client_manager.disconnect_server(server_id)

    # Remove from memory registry
    removed_reg = await registry.unregister_server(server_id)

    # Delete from database
    removed_db = await delete_server_entity(session, server_id)

    if not removed_reg and not removed_db:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Server '{server_id}' not found.",
        )

    # Audit log
    await AuditService.log_invocation(
        session=session,
        tool_name="server_unregister",
        server_id=server_id,
        arguments={"id": server_id},
        caller_id=user.caller_id,
        caller_role=user.role.value,
        status="SUCCESS",
        response_summary=f"Permanently unregistered server '{server_id}'",
    )

    return {"message": f"Server '{server_id}' unregistered successfully."}


@router.post("/{server_id}/connect")
async def connect_server(
    server_id: str,
    client_manager: MCPClientManager = Depends(get_client_manager),
    user: AuthenticatedUser = Depends(require_role(UserRole.OPERATOR)),
):
    """Manually initiate an MCP connection to an upstream server."""
    if not is_dynamic_servers_allowed() and server_id not in PRECONFIGURED_SERVERS:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Dynamic operations on non-preconfigured server '{server_id}' are disabled.",
        )

    success = await client_manager.connect_server(server_id)
    if not success:
        server_info = await client_manager.registry.get_server(server_id)
        err = server_info.last_error if server_info else "Connection failed"
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Failed to connect to server '{server_id}': {err}",
        )
    return {"message": f"Successfully connected to '{server_id}'."}


@router.post("/{server_id}/disconnect")
async def disconnect_server(
    server_id: str,
    client_manager: MCPClientManager = Depends(get_client_manager),
    user: AuthenticatedUser = Depends(require_role(UserRole.OPERATOR)),
):
    """Disconnect an active upstream server."""
    if not is_dynamic_servers_allowed() and server_id not in PRECONFIGURED_SERVERS:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Dynamic operations on non-preconfigured server '{server_id}' are disabled.",
        )

    await client_manager.disconnect_server(server_id)
    return {"message": f"Server '{server_id}' disconnected."}
