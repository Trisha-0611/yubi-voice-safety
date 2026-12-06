"""FastAPI application exposing voice safety validation, adversarial, benchmark, and audit APIs."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession

from src.adversarial.runner import AdversarialTestingEngine
from src.analytics.reporting import compute_dashboard_summary, export_audit_logs
from src.config import get_settings
from src.database.engine import get_db_session, init_db
from src.database.repository import AuditRepository
from src.invariants.verifier import get_invariant_catalog
from src.models.schemas import (
    AdversarialReport,
    BenchmarkConfig,
    BenchmarkMetrics,
    CallRequest,
    CallTurnResponse,
    DashboardSummary,
)
from src.monitoring.logger import get_logger
from src.monitoring.metrics import get_metrics_collector
from src.pipeline import SafetyPipeline
from src.safety.policies import load_policy_registry
from src.simulation.workload import WorkloadSimulationEngine

logger = get_logger(__name__)


def create_app() -> FastAPI:
    """Create and configure the FastAPI application instance."""
    settings = get_settings()
    pipeline = SafetyPipeline()
    adversarial_engine = AdversarialTestingEngine(pipeline=pipeline)
    workload_engine = WorkloadSimulationEngine(pipeline=pipeline)
    policy_registry = load_policy_registry()

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        await init_db()
        logger.info("Voice safety database initialized")
        yield

    app = FastAPI(
        title=settings.app_name,
        version="1.0.0",
        description=(
            "Continuous validation, invariant verification, adversarial testing, "
            "and 100k-scale simulation framework for autonomous AI voice agents."
        ),
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(_request: Any, exc: Exception) -> JSONResponse:
        logger.error("Unhandled API exception", extra={"extra_fields": {"error": str(exc)}})
        return JSONResponse(
            status_code=500,
            content={"detail": "Internal server error while processing request."},
        )

    @app.get("/health")
    async def health_check() -> dict[str, Any]:
        return {
            "status": "healthy",
            "service": settings.app_name,
            "environment": settings.environment,
            "llm_provider": settings.llm_provider,
            "demo_mode": not bool(settings.openai_api_key),
        }

    @app.post("/api/v1/calls/process", response_model=CallTurnResponse)
    async def process_call(
        request: CallRequest,
        session: AsyncSession = Depends(get_db_session),
    ) -> CallTurnResponse:
        """Process a single voice-agent call turn through safety & invariant verification."""
        response, audit_record = await pipeline.process_call(request)
        repo = AuditRepository(session)
        await repo.save_audit_record(audit_record)
        return response

    @app.post("/api/v1/adversarial/run", response_model=AdversarialReport)
    async def run_adversarial_suite(
        agent_mode: str = Query(default="hardened", pattern="^(hardened|vulnerable)$"),
        session: AsyncSession = Depends(get_db_session),
    ) -> AdversarialReport:
        """Run the adversarial test suite and persist results + audit records."""
        report, audit_records = await adversarial_engine.run_suite(agent_mode=agent_mode)
        repo = AuditRepository(session)
        await repo.save_audit_batch(audit_records)
        await repo.save_adversarial_run(report)
        return report

    @app.get("/api/v1/adversarial/latest", response_model=AdversarialReport | None)
    async def get_latest_adversarial(
        session: AsyncSession = Depends(get_db_session),
    ) -> AdversarialReport | None:
        """Fetch latest persisted adversarial test report."""
        repo = AuditRepository(session)
        return await repo.get_latest_adversarial_run()

    @app.post("/api/v1/benchmarks/run", response_model=BenchmarkMetrics)
    async def run_benchmark(config: BenchmarkConfig) -> BenchmarkMetrics:
        """Run a configurable simulated workload benchmark (up to 100,000 calls)."""
        return await workload_engine.run_benchmark(config)

    @app.get("/api/v1/benchmarks/latest", response_model=BenchmarkMetrics | None)
    async def get_latest_benchmark(
        session: AsyncSession = Depends(get_db_session),
    ) -> BenchmarkMetrics | None:
        """Fetch most recent benchmark run metrics."""
        repo = AuditRepository(session)
        return await repo.get_latest_benchmark_run()

    @app.get("/api/v1/benchmarks/history", response_model=list[BenchmarkMetrics])
    async def list_benchmark_history(
        limit: int = Query(default=20, ge=1, le=100),
        session: AsyncSession = Depends(get_db_session),
    ) -> list[BenchmarkMetrics]:
        """List recent benchmark runs."""
        repo = AuditRepository(session)
        return await repo.list_benchmark_runs(limit=limit)

    @app.get("/api/v1/audit/logs")
    async def list_audit_logs(
        limit: int = Query(default=100, ge=1, le=1000),
        offset: int = Query(default=0, ge=0),
        status: str | None = Query(default=None),
        severity: str | None = Query(default=None),
        policy: str | None = Query(default=None),
        conversation_id: str | None = Query(default=None),
        search_text: str | None = Query(default=None),
        invariants_held: bool | None = Query(default=None),
        session: AsyncSession = Depends(get_db_session),
    ) -> dict[str, Any]:
        """Query filterable audit logs."""
        repo = AuditRepository(session)
        items, total = await repo.query_audit_logs(
            limit=limit,
            offset=offset,
            status=status,
            severity=severity,
            policy=policy,
            conversation_id=conversation_id,
            search_text=search_text,
            invariants_held=invariants_held,
        )
        return {"total": total, "limit": limit, "offset": offset, "items": items}

    @app.get("/api/v1/audit/export")
    async def export_audit(
        fmt: str = Query(default="csv", pattern="^(csv|json)$"),
        limit: int = Query(default=5000, ge=1, le=100000),
        session: AsyncSession = Depends(get_db_session),
    ) -> FileResponse:
        """Export audit logs to CSV or JSON file and download."""
        repo = AuditRepository(session)
        items, _ = await repo.query_audit_logs(limit=limit, offset=0)
        if not items:
            raise HTTPException(status_code=404, detail="No audit records available to export.")
        out_path = Path(settings.reports_dir) / f"audit_export.{fmt}"
        export_audit_logs(items, fmt=fmt, output_path=out_path)
        media_type = "text/csv" if fmt == "csv" else "application/json"
        return FileResponse(path=out_path, filename=out_path.name, media_type=media_type)

    @app.get("/api/v1/analytics/summary", response_model=DashboardSummary)
    async def get_analytics_summary(
        session: AsyncSession = Depends(get_db_session),
    ) -> DashboardSummary:
        """Compute aggregate KPI metrics and safety score from persisted audit logs."""
        repo = AuditRepository(session)
        records = await repo.get_all_for_analytics()
        return compute_dashboard_summary(records)

    @app.get("/api/v1/monitoring/live")
    async def get_live_monitoring() -> dict[str, Any]:
        """Return real-time sliding-window telemetry from the active process."""
        return get_metrics_collector().snapshot()

    @app.get("/api/v1/policies")
    async def get_policies_and_invariants() -> dict[str, Any]:
        """Return configured safety policy rules and formal invariant definitions."""
        return {
            "policies": policy_registry.list_rules(),
            "invariants": get_invariant_catalog(),
        }

    return app


app = create_app()
