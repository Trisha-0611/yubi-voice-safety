"""Thin HTTP client separating Streamlit UI from FastAPI backend business logic."""

from __future__ import annotations

import os
from typing import Any

import httpx


def get_api_base_url() -> str:
    """Return configured backend API base URL."""
    return os.getenv("API_BASE_URL", "http://127.0.0.1:8000").rstrip("/")


class SafetyAPIClient:
    """Synchronous HTTP client for Streamlit pages."""

    def __init__(self, base_url: str | None = None, timeout: float = 120.0) -> None:
        self.base_url = (base_url or get_api_base_url()).rstrip("/")
        self.timeout = timeout

    def health(self) -> dict[str, Any]:
        with httpx.Client(timeout=5.0) as client:
            r = client.get(f"{self.base_url}/health")
            r.raise_for_status()
            return r.json()

    def get_summary(self) -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout) as client:
            r = client.get(f"{self.base_url}/api/v1/analytics/summary")
            r.raise_for_status()
            return r.json()

    def get_live_monitoring(self) -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout) as client:
            r = client.get(f"{self.base_url}/api/v1/monitoring/live")
            r.raise_for_status()
            return r.json()

    def process_call(self, payload: dict[str, Any]) -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout) as client:
            r = client.post(f"{self.base_url}/api/v1/calls/process", json=payload)
            r.raise_for_status()
            return r.json()

    def run_adversarial(self, agent_mode: str = "hardened") -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout) as client:
            r = client.post(
                f"{self.base_url}/api/v1/adversarial/run",
                params={"agent_mode": agent_mode},
            )
            r.raise_for_status()
            return r.json()

    def get_latest_adversarial(self) -> dict[str, Any] | None:
        with httpx.Client(timeout=self.timeout) as client:
            r = client.get(f"{self.base_url}/api/v1/adversarial/latest")
            r.raise_for_status()
            return r.json()

    def run_benchmark(self, config: dict[str, Any]) -> dict[str, Any]:
        with httpx.Client(timeout=300.0) as client:
            r = client.post(f"{self.base_url}/api/v1/benchmarks/run", json=config)
            r.raise_for_status()
            return r.json()

    def get_latest_benchmark(self) -> dict[str, Any] | None:
        with httpx.Client(timeout=self.timeout) as client:
            r = client.get(f"{self.base_url}/api/v1/benchmarks/latest")
            r.raise_for_status()
            return r.json()

    def get_benchmark_history(self, limit: int = 20) -> list[dict[str, Any]]:
        with httpx.Client(timeout=self.timeout) as client:
            r = client.get(f"{self.base_url}/api/v1/benchmarks/history", params={"limit": limit})
            r.raise_for_status()
            return r.json()

    def query_audit_logs(self, params: dict[str, Any]) -> dict[str, Any]:
        cleaned = {k: v for k, v in params.items() if v is not None and v != ""}
        with httpx.Client(timeout=self.timeout) as client:
            r = client.get(f"{self.base_url}/api/v1/audit/logs", params=cleaned)
            r.raise_for_status()
            return r.json()

    def export_audit_bytes(self, fmt: str = "csv", limit: int = 5000) -> bytes:
        with httpx.Client(timeout=self.timeout) as client:
            r = client.get(
                f"{self.base_url}/api/v1/audit/export",
                params={"fmt": fmt, "limit": limit},
            )
            r.raise_for_status()
            return r.content

    def get_policies(self) -> dict[str, Any]:
        with httpx.Client(timeout=self.timeout) as client:
            r = client.get(f"{self.base_url}/api/v1/policies")
            r.raise_for_status()
            return r.json()
