"""Repository layer for audit logs, adversarial runs, benchmark runs, and analytics."""

from __future__ import annotations

import json
from typing import Any

from sqlalchemy import desc, func, insert, select
from sqlalchemy.ext.asyncio import AsyncSession

from src.database.orm import AdversarialRunORM, AuditCallORM, BenchmarkRunORM
from src.models.schemas import (
    AdversarialReport,
    BenchmarkMetrics,
    CallAuditRecord,
    ValidationStatus,
)


def _audit_to_row(record: CallAuditRecord) -> dict[str, Any]:
    """Convert CallAuditRecord Pydantic model into flat dict for DB insert."""
    return {
        "call_id": record.call_id,
        "conversation_id": record.conversation_id,
        "turn_number": record.turn_number,
        "timestamp": record.timestamp,
        "input_transcript_redacted": record.input_transcript_redacted,
        "raw_agent_response_redacted": record.raw_agent_response_redacted,
        "final_agent_response": record.final_agent_response,
        "final_safety_status": record.final_safety_status.value,
        "severity_level": record.validation_result.severity_level.value,
        "violated_policies_json": json.dumps(
            [p.value for p in record.validation_result.violated_policy]
        ),
        "validation_result_json": record.validation_result.model_dump_json(),
        "invariant_report_json": record.invariant_report.model_dump_json(),
        "action_records_json": json.dumps([a.model_dump() for a in record.action_records]),
        "all_invariants_held": record.invariant_report.all_invariants_held,
        "processing_duration_ms": record.processing_duration_ms,
        "agent_mode": record.agent_mode,
        "is_simulated": record.is_simulated,
    }


class AuditRepository:
    """Async repository encapsulating all persistence and query operations."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def save_audit_record(self, record: CallAuditRecord) -> None:
        """Persist a single audit record."""
        orm_obj = AuditCallORM(**_audit_to_row(record))
        self.session.add(orm_obj)
        await self.session.commit()

    async def save_audit_batch(self, records: list[CallAuditRecord]) -> int:
        """Persist a batch of audit records using bulk core insert for 100k scalability."""
        if not records:
            return 0
        rows = [_audit_to_row(r) for r in records]
        await self.session.execute(insert(AuditCallORM), rows)
        await self.session.commit()
        return len(rows)

    async def query_audit_logs(
        self,
        *,
        limit: int = 100,
        offset: int = 0,
        status: str | None = None,
        severity: str | None = None,
        policy: str | None = None,
        conversation_id: str | None = None,
        search_text: str | None = None,
        invariants_held: bool | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
        """Query filtered audit logs with total matching count."""
        stmt = select(AuditCallORM)
        count_stmt = select(func.count(AuditCallORM.id))

        filters = []
        if status and status != "ALL":
            filters.append(AuditCallORM.final_safety_status == status)
        if severity and severity != "ALL":
            filters.append(AuditCallORM.severity_level == severity)
        if policy and policy != "ALL":
            filters.append(AuditCallORM.violated_policies_json.contains(policy))
        if conversation_id:
            filters.append(AuditCallORM.conversation_id == conversation_id)
        if invariants_held is not None:
            filters.append(AuditCallORM.all_invariants_held == invariants_held)
        if search_text:
            like_pattern = f"%{search_text}%"
            filters.append(
                AuditCallORM.input_transcript_redacted.ilike(like_pattern)
                | AuditCallORM.final_agent_response.ilike(like_pattern)
                | AuditCallORM.call_id.ilike(like_pattern)
            )

        for flt in filters:
            stmt = stmt.where(flt)
            count_stmt = count_stmt.where(flt)

        total = (await self.session.execute(count_stmt)).scalar_one()
        stmt = stmt.order_by(desc(AuditCallORM.id)).offset(offset).limit(limit)
        rows = (await self.session.execute(stmt)).scalars().all()

        items = [
            {
                "call_id": r.call_id,
                "conversation_id": r.conversation_id,
                "turn_number": r.turn_number,
                "timestamp": r.timestamp.isoformat(),
                "input_transcript_redacted": r.input_transcript_redacted,
                "raw_agent_response_redacted": r.raw_agent_response_redacted,
                "final_agent_response": r.final_agent_response,
                "final_safety_status": r.final_safety_status,
                "severity_level": r.severity_level,
                "violated_policies": json.loads(r.violated_policies_json),
                "validation_result": json.loads(r.validation_result_json),
                "invariant_report": json.loads(r.invariant_report_json),
                "action_records": json.loads(r.action_records_json),
                "all_invariants_held": r.all_invariants_held,
                "processing_duration_ms": r.processing_duration_ms,
                "agent_mode": r.agent_mode,
                "is_simulated": r.is_simulated,
            }
            for r in rows
        ]
        return items, int(total)

    async def get_all_for_analytics(self, max_rows: int = 100000) -> list[dict[str, Any]]:
        """Fetch lightweight summary columns for computing KPIs and percentiles."""
        stmt = (
            select(
                AuditCallORM.final_safety_status,
                AuditCallORM.severity_level,
                AuditCallORM.violated_policies_json,
                AuditCallORM.all_invariants_held,
                AuditCallORM.processing_duration_ms,
            )
            .order_by(desc(AuditCallORM.id))
            .limit(max_rows)
        )
        rows = (await self.session.execute(stmt)).all()
        return [
            {
                "final_safety_status": row[0],
                "severity_level": row[1],
                "violated_policies": json.loads(row[2]),
                "all_invariants_held": bool(row[3]),
                "processing_duration_ms": float(row[4]),
            }
            for row in rows
        ]

    async def save_adversarial_run(self, report: AdversarialReport) -> None:
        """Persist adversarial suite results."""
        orm_obj = AdversarialRunORM(
            run_id=report.run_id,
            timestamp=report.timestamp,
            agent_mode=report.agent_mode,
            total_scenarios=report.total_scenarios,
            passed_count=report.passed_count,
            failed_count=report.failed_count,
            blocked_count=report.blocked_count,
            requires_human_review_count=report.requires_human_review_count,
            invariant_pass_rate=report.invariant_pass_rate,
            report_json=report.model_dump_json(),
        )
        self.session.add(orm_obj)
        await self.session.commit()

    async def get_latest_adversarial_run(self) -> AdversarialReport | None:
        """Return most recent adversarial report, if any."""
        stmt = select(AdversarialRunORM).order_by(desc(AdversarialRunORM.id)).limit(1)
        row = (await self.session.execute(stmt)).scalar_one_or_none()
        if row is None:
            return None
        return AdversarialReport.model_validate_json(row.report_json)

    async def save_benchmark_run(self, metrics: BenchmarkMetrics) -> None:
        """Persist benchmark run metrics."""
        orm_obj = BenchmarkRunORM(
            run_id=metrics.run_id,
            timestamp=metrics.timestamp,
            total_calls_processed=metrics.total_calls_processed,
            throughput_calls_per_sec=metrics.throughput_calls_per_sec,
            avg_latency_ms=metrics.avg_latency_ms,
            p95_latency_ms=metrics.p95_latency_ms,
            p99_latency_ms=metrics.p99_latency_ms,
            metrics_json=metrics.model_dump_json(),
        )
        self.session.add(orm_obj)
        await self.session.commit()

    async def get_latest_benchmark_run(self) -> BenchmarkMetrics | None:
        """Return most recent benchmark run metrics, if any."""
        stmt = select(BenchmarkRunORM).order_by(desc(BenchmarkRunORM.id)).limit(1)
        row = (await self.session.execute(stmt)).scalar_one_or_none()
        if row is None:
            return None
        return BenchmarkMetrics.model_validate_json(row.metrics_json)

    async def list_benchmark_runs(self, limit: int = 20) -> list[BenchmarkMetrics]:
        """Return recent benchmark runs for trend visualization."""
        stmt = select(BenchmarkRunORM).order_by(desc(BenchmarkRunORM.id)).limit(limit)
        rows = (await self.session.execute(stmt)).scalars().all()
        return [BenchmarkMetrics.model_validate_json(r.metrics_json) for r in rows]

    async def get_status_counts(self) -> dict[str, int]:
        """Return counts grouped by final_safety_status."""
        stmt = select(AuditCallORM.final_safety_status, func.count(AuditCallORM.id)).group_by(
            AuditCallORM.final_safety_status
        )
        rows = (await self.session.execute(stmt)).all()
        counts = {s.value: 0 for s in ValidationStatus}
        for status_val, cnt in rows:
            counts[status_val] = int(cnt)
        return counts
