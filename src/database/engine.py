"""SQLAlchemy async database engine and initialization with SQLite WAL optimization."""

from __future__ import annotations

from collections.abc import AsyncGenerator
from pathlib import Path
from typing import Any

from sqlalchemy import event
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from src.config import get_settings
from src.database.orm import Base

_engine: AsyncEngine | None = None
_session_factory: async_sessionmaker[AsyncSession] | None = None


def _ensure_sqlite_dir(database_url: str) -> None:
    """Create parent directory for local SQLite files if needed."""
    if database_url.startswith("sqlite") and ":///" in database_url:
        raw_path = database_url.split(":///", 1)[1].split("?", 1)[0]
        if raw_path and raw_path != ":memory:":
            Path(raw_path).parent.mkdir(parents=True, exist_ok=True)


def _configure_sqlite_pragmas(engine: AsyncEngine) -> None:
    """Enable WAL mode and busy timeout for concurrent high-throughput writes."""

    @event.listens_for(engine.sync_engine, "connect")
    def _set_sqlite_pragma(dbapi_connection: Any, _connection_record: Any) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL;")
        cursor.execute("PRAGMA synchronous=NORMAL;")
        cursor.execute("PRAGMA busy_timeout=10000;")
        cursor.execute("PRAGMA temp_store=MEMORY;")
        cursor.close()


def get_engine(database_url: str | None = None) -> AsyncEngine:
    """Return or create the async SQLAlchemy engine."""
    global _engine, _session_factory
    if _engine is None:
        url = database_url or get_settings().database_url
        _ensure_sqlite_dir(url)
        connect_args = {"timeout": 30} if url.startswith("sqlite") else {}
        _engine = create_async_engine(url, echo=False, future=True, connect_args=connect_args)
        if url.startswith("sqlite"):
            _configure_sqlite_pragmas(_engine)
        _session_factory = async_sessionmaker(
            bind=_engine,
            class_=AsyncSession,
            expire_on_commit=False,
        )
    return _engine


def AsyncSessionLocal() -> AsyncSession:
    """Return a new AsyncSession bound to the configured engine."""
    if _session_factory is None:
        get_engine()
    assert _session_factory is not None
    return _session_factory()


async def get_db_session() -> AsyncGenerator[AsyncSession, None]:
    """FastAPI dependency yielding an async database session."""
    async with AsyncSessionLocal() as session:
        yield session


async def init_db(database_url: str | None = None) -> None:
    """Create all database tables idempotently."""
    engine = get_engine(database_url)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


async def reset_engine() -> None:
    """Dispose current engine (used by tests to swap databases cleanly)."""
    global _engine, _session_factory
    if _engine is not None:
        await _engine.dispose()
    _engine = None
    _session_factory = None
