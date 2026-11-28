"""Domain models representing upstream MCP server configurations and runtime status."""
from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
import json
from typing import Any, Optional
from pydantic import BaseModel, Field as PydanticField
from sqlmodel import Field, SQLModel

from toolbridge.security.policy import UserRole


class TransportType(str, Enum):
    """Supported MCP upstream transport types."""
    STDIO = "stdio"
    SSE = "sse"
    STREAMABLE_HTTP = "streamable_http"


class ServerStatus(str, Enum):
    """Runtime lifecycle states for an upstream MCP server."""
    DISCONNECTED = "DISCONNECTED"
    CONNECTING = "CONNECTING"
    CONNECTED = "CONNECTED"
    UNHEALTHY = "UNHEALTHY"
    FAILED = "FAILED"


class UpstreamServerConfig(BaseModel):
    """Static configuration for connecting to an upstream MCP server."""
    id: str = PydanticField(..., description="Unique alphanumeric identifier for the server (e.g. 'github', 'fs')")
    name: str = PydanticField(..., description="Human-readable server name")
    transport: TransportType = PydanticField(default=TransportType.STDIO, description="Transport type")
    command: str | None = PydanticField(default=None, description="Executable command for stdio transport")
    args: list[str] = PydanticField(default_factory=list, description="Command arguments for stdio transport")
    env: dict[str, str] = PydanticField(default_factory=dict, description="Environment variables passed to subprocess")
    url: str | None = PydanticField(default=None, description="HTTP/SSE URL for network transports")
    enabled: bool = PydanticField(default=True, description="Whether the server is enabled in the gateway")
    timeout_seconds: float = PydanticField(default=30.0, description="Default invocation timeout in seconds")


class UpstreamServerInfo(BaseModel):
    """Dynamic runtime state of an upstream MCP server."""
    config: UpstreamServerConfig
    status: ServerStatus = PydanticField(default=ServerStatus.DISCONNECTED)
    connected_at: datetime | None = None
    last_error: str | None = None
    tool_count: int = PydanticField(default=0)


class UpstreamServerEntity(SQLModel, table=True):
    """Persistent SQLModel entity representing an upstream MCP server configuration."""
    __tablename__ = "upstream_servers"

    id: str = Field(primary_key=True, max_length=64, description="Unique server ID (e.g. 'filesystem')")
    name: str = Field(..., max_length=128, description="Human-readable server name")
    transport_type: str = Field(default=TransportType.STDIO.value, max_length=32, description="Transport type")
    command: Optional[str] = Field(default=None, description="Executable command for stdio")
    arguments_json: str = Field(default="[]", description="JSON list of command arguments")
    env_json: str = Field(default="{}", description="JSON dictionary of encrypted/protected environment variables")
    endpoint: Optional[str] = Field(default=None, description="HTTP/SSE URL endpoint if applicable")
    enabled: bool = Field(default=True, index=True, description="Whether server is enabled for gateway usage")
    timeout_seconds: float = Field(default=30.0, description="Default invocation timeout in seconds")
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @classmethod
    def from_config(cls, config: UpstreamServerConfig) -> UpstreamServerEntity:
        from toolbridge.security.crypto import protect_env_dict
        now = datetime.now(timezone.utc)
        return cls(
            id=config.id,
            name=config.name,
            transport_type=config.transport.value if isinstance(config.transport, TransportType) else str(config.transport),
            command=config.command,
            arguments_json=json.dumps(config.args),
            env_json=protect_env_dict(config.env),
            endpoint=config.url,
            enabled=config.enabled,
            timeout_seconds=config.timeout_seconds,
            created_at=now,
            updated_at=now,
        )

    @property
    def args(self) -> list[str]:
        """Convenience property to access deserialized arguments."""
        try:
            parsed = json.loads(self.arguments_json)
            return parsed if isinstance(parsed, list) else []
        except Exception:
            return []

    def to_config(self) -> UpstreamServerConfig:
        from toolbridge.security.crypto import unprotect_env_json
        try:
            transport = TransportType(self.transport_type)
        except Exception:
            transport = TransportType.STDIO

        try:
            args = json.loads(self.arguments_json)
            if not isinstance(args, list):
                args = []
        except Exception:
            args = []

        return UpstreamServerConfig(
            id=self.id,
            name=self.name,
            transport=transport,
            command=self.command,
            args=args,
            env=unprotect_env_json(self.env_json),
            url=self.endpoint,
            enabled=self.enabled,
            timeout_seconds=self.timeout_seconds,
        )

    def to_public_dict(self) -> dict[str, Any]:
        """Return non-sensitive dictionary representation safe for API and Dashboard."""
        from toolbridge.security.crypto import mask_env_json
        try:
            args = json.loads(self.arguments_json)
        except Exception:
            args = []
        return {
            "id": self.id,
            "name": self.name,
            "transport_type": self.transport_type,
            "command": self.command,
            "args": args,
            "env": mask_env_json(self.env_json),
            "endpoint": self.endpoint,
            "enabled": self.enabled,
            "timeout_seconds": self.timeout_seconds,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }
