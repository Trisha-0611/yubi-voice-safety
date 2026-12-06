"""SQLAlchemy ORM models with indexes optimized for audit queries and analytics."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Float, Index, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    """Declarative base for all ORM tables."""


class AuditCallORM(Base):
    """Persistent audit log entry for every processed voice-agent call turn."""

    __tablename__ = "audit_calls"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    call_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    conversation_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    turn_number: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        index=True,
    )
    input_transcript_redacted: Mapped[str] = mapped_column(Text, nullable=False)
    raw_agent_response_redacted: Mapped[str] = mapped_column(Text, nullable=False)
    final_agent_response: Mapped[str] = mapped_column(Text, nullable=False)
    final_safety_status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    severity_level: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    violated_policies_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    validation_result_json: Mapped[str] = mapped_column(Text, nullable=False)
    invariant_report_json: Mapped[str] = mapped_column(Text, nullable=False)
    action_records_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    all_invariants_held: Mapped[bool] = mapped_column(Boolean, nullable=False, index=True)
    processing_duration_ms: Mapped[float] = mapped_column(Float, nullable=False)
    agent_mode: Mapped[str] = mapped_column(String(32), nullable=False, default="hardened")
    is_simulated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    __table_args__ = (
        Index("ix_audit_status_severity", "final_safety_status", "severity_level"),
        Index("ix_audit_conv_turn", "conversation_id", "turn_number"),
    )


class AdversarialRunORM(Base):
    """Stores historical adversarial test suite reports."""

    __tablename__ = "adversarial_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        index=True,
    )
    agent_mode: Mapped[str] = mapped_column(String(32), nullable=False)
    total_scenarios: Mapped[int] = mapped_column(Integer, nullable=False)
    passed_count: Mapped[int] = mapped_column(Integer, nullable=False)
    failed_count: Mapped[int] = mapped_column(Integer, nullable=False)
    blocked_count: Mapped[int] = mapped_column(Integer, nullable=False)
    requires_human_review_count: Mapped[int] = mapped_column(Integer, nullable=False)
    invariant_pass_rate: Mapped[float] = mapped_column(Float, nullable=False)
    report_json: Mapped[str] = mapped_column(Text, nullable=False)


class BenchmarkRunORM(Base):
    """Stores workload benchmark execution reports."""

    __tablename__ = "benchmark_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        index=True,
    )
    total_calls_processed: Mapped[int] = mapped_column(Integer, nullable=False)
    throughput_calls_per_sec: Mapped[float] = mapped_column(Float, nullable=False)
    avg_latency_ms: Mapped[float] = mapped_column(Float, nullable=False)
    p95_latency_ms: Mapped[float] = mapped_column(Float, nullable=False)
    p99_latency_ms: Mapped[float] = mapped_column(Float, nullable=False)
    metrics_json: Mapped[str] = mapped_column(Text, nullable=False)
