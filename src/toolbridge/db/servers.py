"""Database repository for persistent upstream MCP server configurations."""
from __future__ import annotations

from datetime import datetime, timezone
import logging
import os
import sys
from typing import Sequence
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from toolbridge.models.server import TransportType, UpstreamServerConfig, UpstreamServerEntity
from toolbridge.security.guards.filesystem import resolve_sandbox_root

logger = logging.getLogger("toolbridge.db.servers")


async def get_server_entity(session: AsyncSession, server_id: str) -> UpstreamServerEntity | None:
    """Retrieve persistent upstream server entity by ID."""
    statement = select(UpstreamServerEntity).where(UpstreamServerEntity.id == server_id)
    result = await session.execute(statement)
    return result.scalars().first()


async def get_all_server_entities(
    session: AsyncSession,
    enabled_only: bool = False,
) -> Sequence[UpstreamServerEntity]:
    """Retrieve all persistent upstream server configurations."""
    statement = select(UpstreamServerEntity)
    if enabled_only:
        statement = statement.where(UpstreamServerEntity.enabled == True)  # noqa: E712
    result = await session.execute(statement)
    return result.scalars().all()


async def save_server_entity(
    session: AsyncSession,
    config: UpstreamServerConfig,
) -> UpstreamServerEntity:
    """Persist or update an upstream server configuration."""
    existing = await get_server_entity(session, config.id)
    entity = UpstreamServerEntity.from_config(config)

    if existing:
        existing.name = entity.name
        existing.transport_type = entity.transport_type
        existing.command = entity.command
        existing.arguments_json = entity.arguments_json
        existing.env_json = entity.env_json
        existing.endpoint = entity.endpoint
        existing.enabled = entity.enabled
        existing.timeout_seconds = entity.timeout_seconds
        existing.updated_at = datetime.now(timezone.utc)
        session.add(existing)
        await session.commit()
        await session.refresh(existing)
        return existing
    else:
        session.add(entity)
        await session.commit()
        await session.refresh(entity)
        return entity


async def delete_server_entity(session: AsyncSession, server_id: str) -> bool:
    """Delete an upstream server configuration from the database."""
    entity = await get_server_entity(session, server_id)
    if not entity:
        return False
    await session.delete(entity)
    await session.commit()
    return True


async def set_server_enabled_status(
    session: AsyncSession,
    server_id: str,
    enabled: bool,
) -> UpstreamServerEntity | None:
    """Enable or disable an upstream server configuration."""
    entity = await get_server_entity(session, server_id)
    if not entity:
        return None
    entity.enabled = enabled
    entity.updated_at = datetime.now(timezone.utc)
    session.add(entity)
    await session.commit()
    await session.refresh(entity)
    return entity


async def seed_default_servers_if_empty(session: AsyncSession) -> list[UpstreamServerEntity]:
    """Seed standard default upstreams (Filesystem, Postgres, GitHub) if database is empty."""
    statement = select(UpstreamServerEntity)
    result = await session.execute(statement)
    existing = result.scalars().all()
    if existing:
        return list(existing)

    logger.info("Initializing persistent upstream server defaults in database...")
    fs_sandbox = str(resolve_sandbox_root())
    defaults = [
        UpstreamServerConfig(
            id="filesystem",
            name="Sandboxed Filesystem Server",
            transport=TransportType.STDIO,
            command=sys.executable,
            args=["-m", "toolbridge.upstreams.filesystem.server"],
            env={"FILESYSTEM_SANDBOX_ROOT": fs_sandbox},
            enabled=True,
        ),
        UpstreamServerConfig(
            id="postgres",
            name="PostgreSQL Server",
            transport=TransportType.STDIO,
            command=sys.executable,
            args=["-m", "toolbridge.upstreams.postgres.server"],
            enabled=True,
        ),
        UpstreamServerConfig(
            id="github",
            name="GitHub Server",
            transport=TransportType.STDIO,
            command=sys.executable,
            args=["-m", "toolbridge.upstreams.github.server"],
            env={"GITHUB_PERSONAL_ACCESS_TOKEN": os.environ.get("GITHUB_PERSONAL_ACCESS_TOKEN", "")},
            enabled=True,
        ),
    ]

    seeded: list[UpstreamServerEntity] = []
    for cfg in defaults:
        ent = UpstreamServerEntity.from_config(cfg)
        session.add(ent)
        seeded.append(ent)
    await session.commit()
    for ent in seeded:
        await session.refresh(ent)
    logger.info(f"Seeded {len(seeded)} default upstream servers into database.")
    return seeded
