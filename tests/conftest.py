"""Shared pytest fixtures providing isolated temporary SQLite DBs and fresh pipeline instances."""

from __future__ import annotations

from pathlib import Path
from typing import AsyncGenerator

import pytest
import pytest_asyncio
from httpx import ASGITransport, AsyncClient

from src.agent.simulator import VoiceAgentSimulator
from src.api.main import create_app
from src.config import get_settings
from src.database.engine import init_db, reset_engine
from src.pipeline import SafetyPipeline


@pytest_asyncio.fixture
async def isolated_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AsyncGenerator[Path, None]:
    """Configure an isolated temporary SQLite database per test."""
    db_file = tmp_path / "test_voice_safety.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{db_file.as_posix()}")
    monkeypatch.setenv("REPORTS_DIR", str(tmp_path / "reports"))
    get_settings.cache_clear()
    await reset_engine()
    await init_db()
    try:
        yield db_file
    finally:
        await reset_engine()
        get_settings.cache_clear()


@pytest.fixture
def pipeline() -> SafetyPipeline:
    """Return a fresh SafetyPipeline instance with isolated session store."""
    return SafetyPipeline(simulator=VoiceAgentSimulator())


@pytest_asyncio.fixture
async def api_client(isolated_db: Path) -> AsyncGenerator[AsyncClient, None]:
    """Return an async HTTP client wired to the FastAPI app and isolated DB."""
    app = create_app()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield client
