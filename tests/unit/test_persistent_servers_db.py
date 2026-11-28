"""Unit tests for persistent upstream MCP server SQLModel database models and operations."""
from __future__ import annotations

import os
from pathlib import Path
import tempfile
import pytest
from sqlmodel import SQLModel

from toolbridge.db.servers import (
    delete_server_entity,
    get_all_server_entities,
    get_server_entity,
    save_server_entity,
    seed_default_servers_if_empty,
    set_server_enabled_status,
)
from toolbridge.db.session import dispose_engine, get_engine, get_session, init_db
from toolbridge.models.server import TransportType, UpstreamServerConfig, UpstreamServerEntity
from toolbridge.security.crypto import decrypt_secret, encrypt_secret, mask_env_json, protect_env_dict, unprotect_env_json


@pytest.fixture
async def temp_db():
    """Create an isolated SQLite database file for testing persistence."""
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "test_servers.db"
        db_url = f"sqlite+aiosqlite:///{db_path}"
        engine = get_engine(db_url)
        await init_db(engine)
        yield engine, db_url
        await dispose_engine()


@pytest.mark.asyncio
async def test_crypto_encryption_and_decryption():
    """Verify secrets are encrypted with a prefix and safely decrypted."""
    secret = "ghp_mySuperSecretToken12345"
    encrypted = encrypt_secret(secret)
    assert encrypted != secret
    assert encrypted.startswith("enc:v1:")
    decrypted = decrypt_secret(encrypted)
    assert decrypted == secret

    # Benign string unchanged
    assert decrypt_secret("plain_text") == "plain_text"
    assert encrypt_secret("") == ""


@pytest.mark.asyncio
async def test_protect_and_mask_env_dict():
    """Verify sensitive environment variables are encrypted at rest and masked in public views."""
    env = {
        "NORMAL_VAR": "hello_world",
        "GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_secret_token_12345",
        "DATABASE_PASSWORD": "super_secret_pw",
    }
    protected_json = protect_env_dict(env)
    assert "ghp_secret_token_12345" not in protected_json
    assert "super_secret_pw" not in protected_json
    assert "NORMAL_VAR" in protected_json

    # Deserializing for execution yields original plaintext
    restored = unprotect_env_json(protected_json)
    assert restored["NORMAL_VAR"] == "hello_world"
    assert restored["GITHUB_PERSONAL_ACCESS_TOKEN"] == "ghp_secret_token_12345"
    assert restored["DATABASE_PASSWORD"] == "super_secret_pw"

    # Masking for public display redacts sensitive keys
    masked = mask_env_json(protected_json)
    assert masked["NORMAL_VAR"] == "hello_world"
    assert masked["GITHUB_PERSONAL_ACCESS_TOKEN"] == "[REDACTED]"
    assert masked["DATABASE_PASSWORD"] == "[REDACTED]"


@pytest.mark.asyncio
async def test_server_entity_crud(temp_db):
    """Verify create, read, update, and delete on UpstreamServerEntity."""
    engine, _ = temp_db
    async with get_session(engine) as session:
        # 1. Create
        config = UpstreamServerConfig(
            id="unit-test-server",
            name="Unit Test MCP Server",
            transport=TransportType.STDIO,
            command="python",
            args=["-m", "my_module"],
            env={"SECRET_KEY": "pass123", "SAFE": "value"},
            enabled=True,
            timeout_seconds=45.0,
        )
        saved = await save_server_entity(session, config)
        assert saved.id == "unit-test-server"
        assert saved.name == "Unit Test MCP Server"
        assert saved.timeout_seconds == 45.0

        # 2. Read
        fetched = await get_server_entity(session, "unit-test-server")
        assert fetched is not None
        assert fetched.id == "unit-test-server"
        cfg = fetched.to_config()
        assert cfg.args == ["-m", "my_module"]
        assert cfg.env["SECRET_KEY"] == "pass123"

        pub = fetched.to_public_dict()
        assert pub["env"]["SECRET_KEY"] == "[REDACTED]"
        assert pub["env"]["SAFE"] == "value"

        # 3. Update
        config.name = "Renamed MCP Server"
        config.timeout_seconds = 15.0
        updated = await save_server_entity(session, config)
        assert updated.name == "Renamed MCP Server"
        assert updated.timeout_seconds == 15.0

        # 4. Toggle enabled
        disabled = await set_server_enabled_status(session, "unit-test-server", False)
        assert disabled.enabled is False

        # 5. Delete
        deleted = await delete_server_entity(session, "unit-test-server")
        assert deleted is True
        none_server = await get_server_entity(session, "unit-test-server")
        assert none_server is None


@pytest.mark.asyncio
async def test_seed_default_servers(temp_db):
    """Verify seeding standard defaults when table is empty."""
    engine, _ = temp_db
    async with get_session(engine) as session:
        seeded = await seed_default_servers_if_empty(session)
        assert len(seeded) == 3
        seeded_ids = {s.id for s in seeded}
        assert seeded_ids == {"filesystem", "postgres", "github"}

        # Running again does not duplicate
        seeded_again = await seed_default_servers_if_empty(session)
        assert len(seeded_again) == 3


@pytest.mark.asyncio
async def test_persistence_across_engine_restarts(temp_db):
    """Verify server configurations survive engine disposal and reconnection."""
    engine, db_url = temp_db

    # Write a custom server
    async with get_session(engine) as session:
        cfg = UpstreamServerConfig(
            id="persistent-server-1",
            name="Persistent Server",
            transport=TransportType.STDIO,
            command="python",
            args=["--version"],
            enabled=True,
        )
        await save_server_entity(session, cfg)

    # Dispose the active engine to simulate gateway shutdown
    await dispose_engine()

    # Create a fresh engine against the same database path
    fresh_engine = get_engine(db_url)
    async with get_session(fresh_engine) as session:
        fetched = await get_server_entity(session, "persistent-server-1")
        assert fetched is not None
        assert fetched.id == "persistent-server-1"
        assert fetched.name == "Persistent Server"
        assert fetched.args == ["--version"]
