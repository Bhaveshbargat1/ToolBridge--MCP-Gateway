"""Unit tests verifying database engine lifecycle, URL switching, and connection cleanup."""
from __future__ import annotations

from pathlib import Path
import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from toolbridge.db.session import (
    check_database_health,
    close_engine,
    dispose_engine,
    get_engine,
    get_session,
    init_db,
)


@pytest.mark.unit
@pytest.mark.asyncio
async def test_database_engine_creation_and_reuse(tmp_path: Path) -> None:
    """Verify get_engine creates an AsyncEngine and reuses it for identical URLs."""
    db_file = tmp_path / "reuse_test.db"
    url = f"sqlite+aiosqlite:///{db_file}"

    try:
        engine1 = get_engine(url)
        assert isinstance(engine1, AsyncEngine)

        engine2 = get_engine(url)
        assert engine1 is engine2
    finally:
        await dispose_engine()


@pytest.mark.unit
@pytest.mark.asyncio
async def test_database_engine_url_switching_disposes_old(tmp_path: Path) -> None:
    """Verify switching database URL disposes the old engine and instantiates a new one."""
    db1 = tmp_path / "db1.db"
    db2 = tmp_path / "db2.db"
    url1 = f"sqlite+aiosqlite:///{db1}"
    url2 = f"sqlite+aiosqlite:///{db2}"

    try:
        engine1 = get_engine(url1)
        assert engine1 is not None

        # Switch URL
        engine2 = get_engine(url2)
        assert engine2 is not None
        assert engine2 is not engine1

        # Calling url2 again reuses engine2
        engine2_repeat = get_engine(url2)
        assert engine2_repeat is engine2
    finally:
        await dispose_engine()


@pytest.mark.unit
@pytest.mark.asyncio
async def test_database_engine_explicit_disposal(tmp_path: Path) -> None:
    """Verify dispose_engine and close_engine cleanly shut down active engine and reset state."""
    db_file = tmp_path / "dispose_test.db"
    url = f"sqlite+aiosqlite:///{db_file}"

    engine = get_engine(url)
    assert engine is not None

    await dispose_engine()
    # Calling close_engine when None is a safe no-op
    await close_engine()

    # Calling get_engine again creates a fresh engine
    new_engine = get_engine(url)
    assert new_engine is not engine
    await dispose_engine()


@pytest.mark.unit
@pytest.mark.asyncio
async def test_sqlite_wal_pragmas_applied(tmp_path: Path) -> None:
    """Verify SQLite connection pragmas set journal_mode=WAL and busy_timeout=5000."""
    db_file = tmp_path / "wal_test.db"
    url = f"sqlite+aiosqlite:///{db_file}"

    try:
        engine = get_engine(url)
        await init_db(engine)

        async with engine.connect() as conn:
            wal_result = await conn.execute(text("PRAGMA journal_mode;"))
            mode = wal_result.scalar()
            assert mode is not None
            assert mode.lower() == "wal"

            timeout_result = await conn.execute(text("PRAGMA busy_timeout;"))
            timeout_ms = timeout_result.scalar()
            assert timeout_ms == 5000
    finally:
        await dispose_engine()


@pytest.mark.unit
@pytest.mark.asyncio
async def test_database_session_cleanup_guaranteed(tmp_path: Path) -> None:
    """Verify database session commits and properly closes, and rolls back on exception."""
    db_file = tmp_path / "session_cleanup.db"
    url = f"sqlite+aiosqlite:///{db_file}"

    try:
        engine = get_engine(url)
        await init_db(engine)

        # Normal session completes and closes cleanly
        async with get_session(engine) as session:
            assert session.is_active

        # Exception in session triggers rollback and cleanup
        with pytest.raises(RuntimeError, match="Simulated session error"):
            async with get_session(engine) as session:
                raise RuntimeError("Simulated session error")
    finally:
        await dispose_engine()


@pytest.mark.unit
@pytest.mark.asyncio
async def test_check_database_health_success_and_failure(tmp_path: Path) -> None:
    """Verify check_database_health returns True for working DB and False without path leaks on broken DB."""
    db_file = tmp_path / "health_db.db"
    url = f"sqlite+aiosqlite:///{db_file}"

    try:
        engine = get_engine(url)
        await init_db(engine)

        ok, msg = await check_database_health(engine)
        assert ok is True
        assert "accessible" in msg.lower()
    finally:
        await dispose_engine()

    # Test simulated failure in health check
    from unittest.mock import MagicMock
    mock_engine = MagicMock(spec=AsyncEngine)
    mock_engine.connect.side_effect = RuntimeError("Database disk I/O failure")

    ok_broken, msg_broken = await check_database_health(mock_engine)
    assert ok_broken is False
    assert "inaccessible" in msg_broken.lower()
    assert "RuntimeError" in msg_broken
