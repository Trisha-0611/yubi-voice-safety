"""Single-command local launcher initializing DB and starting FastAPI + Streamlit."""

from __future__ import annotations

import asyncio
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import httpx

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

from src.adversarial.runner import AdversarialTestingEngine
from src.config import get_settings
from src.database.engine import AsyncSessionLocal, init_db
from src.database.repository import AuditRepository
from src.simulation.workload import WorkloadSimulationEngine


async def _bootstrap_db() -> None:
    """Initialize SQLite schema and run initial demo verification if database is empty."""
    await init_db()
    async with AsyncSessionLocal() as session:
        repo = AuditRepository(session)
        _, total = await repo.query_audit_logs(limit=1)
        if total == 0:
            print("[bootstrap] Empty database detected; running initial adversarial + 200-call verification...")
            adv_engine = AdversarialTestingEngine()
            adv_report, adv_audits = await adv_engine.run_suite()
            await repo.save_audit_batch(adv_audits)
            await repo.save_adversarial_run(adv_report)

            from src.models.schemas import BenchmarkConfig

            sim_engine = WorkloadSimulationEngine()
            await sim_engine.run_benchmark(
                BenchmarkConfig(total_calls=200, concurrency=32, batch_size=100, persist_to_db=True)
            )
            print("[bootstrap] Initial audit & adversarial telemetry populated.")


def _port_in_use(host: str, port: int) -> bool:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        return sock.connect_ex((host, port)) == 0


def _wait_for_api(url: str, proc: subprocess.Popen[bytes], timeout_s: float = 20.0) -> None:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"FastAPI process exited early with code {proc.returncode}")
        try:
            r = httpx.get(f"{url}/health", timeout=2.0)
            if r.status_code == 200:
                return
        except Exception:
            pass
        time.sleep(0.4)
    raise RuntimeError(f"FastAPI failed to become healthy at {url} within {timeout_s}s")


def main() -> None:
    settings = get_settings()
    for port in (settings.api_port, settings.streamlit_port):
        if _port_in_use("127.0.0.1", port):
            raise SystemExit(
                f"[launcher] Port {port} is already in use. Stop the existing process on port {port} and retry."
            )

    asyncio.run(_bootstrap_db())

    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT_DIR)
    env["API_BASE_URL"] = f"http://127.0.0.1:{settings.api_port}"

    api_cmd = [
        sys.executable,
        "-m",
        "uvicorn",
        "src.api.main:app",
        "--host",
        settings.api_host,
        "--port",
        str(settings.api_port),
    ]
    ui_cmd = [
        sys.executable,
        "-m",
        "streamlit",
        "run",
        str(ROOT_DIR / "dashboard" / "app.py"),
        "--server.address",
        settings.api_host,
        "--server.port",
        str(settings.streamlit_port),
        "--server.headless",
        "true",
    ]

    print(f"[launcher] Starting FastAPI on http://{settings.api_host}:{settings.api_port}")
    api_proc = subprocess.Popen(api_cmd, cwd=str(ROOT_DIR), env=env)

    try:
        _wait_for_api(f"http://127.0.0.1:{settings.api_port}", api_proc)
        print(f"[launcher] Starting Streamlit dashboard on http://127.0.0.1:{settings.streamlit_port}")
        ui_proc = subprocess.Popen(ui_cmd, cwd=str(ROOT_DIR), env=env)
    except Exception:
        api_proc.terminate()
        raise

    def _shutdown(_sig: int, _frame: object) -> None:
        print("\n[launcher] Shutting down services...")
        ui_proc.terminate()
        api_proc.terminate()
        sys.exit(0)

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)

    while True:
        if api_proc.poll() is not None or ui_proc.poll() is not None:
            ui_proc.terminate()
            api_proc.terminate()
            break
        time.sleep(1.0)


if __name__ == "__main__":
    main()
