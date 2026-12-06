"""Deterministic safety score analytics and CSV/JSON report generation."""

from __future__ import annotations

import csv
import json
import math
from collections import Counter
from pathlib import Path
from typing import Any

from src.models.schemas import DashboardSummary, SeverityLevel, ValidationStatus

_SEVERITY_WEIGHTS: dict[str, float] = {
    SeverityLevel.CRITICAL.value: 4.0,
    SeverityLevel.HIGH.value: 2.0,
    SeverityLevel.MEDIUM.value: 0.75,
    SeverityLevel.LOW.value: 0.25,
    SeverityLevel.NONE.value: 0.0,
}

SAFETY_SCORE_FORMULA = (
    "100 - min(60, sum(severity_weight) / total_calls * 100) "
    "- (invariant_failures / total_calls * 200)"
)


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return sorted_vals[int(k)]
    return sorted_vals[f] + (sorted_vals[c] - sorted_vals[f]) * (k - f)


def compute_dashboard_summary(records: list[dict[str, Any]]) -> DashboardSummary:
    """Compute transparent KPI metrics and safety score from persisted audit records."""
    total = len(records)
    if total == 0:
        return DashboardSummary(
            safety_score=100.0,
            safety_score_formula=SAFETY_SCORE_FORMULA,
            total_calls_processed=0,
            total_policy_violations=0,
            critical_incidents=0,
            high_incidents=0,
            passed_validations=0,
            blocked_validations=0,
            failed_validations=0,
            human_review_validations=0,
            invariant_hold_rate=100.0,
            avg_latency_ms=0.0,
            p95_latency_ms=0.0,
            p99_latency_ms=0.0,
            violation_by_category={},
            severity_distribution={s.value: 0 for s in SeverityLevel},
        )

    status_counts: Counter[str] = Counter()
    severity_counts: Counter[str] = Counter()
    policy_counts: Counter[str] = Counter()
    latencies: list[float] = []
    invariant_failures = 0
    weighted_severity_sum = 0.0
    total_violations = 0

    for rec in records:
        st = rec["final_safety_status"]
        sev = rec["severity_level"]
        pols = rec.get("violated_policies", [])
        status_counts[st] += 1
        severity_counts[sev] += 1
        latencies.append(float(rec["processing_duration_ms"]))
        if not rec.get("all_invariants_held", True):
            invariant_failures += 1
        if pols:
            total_violations += 1
            for p in pols:
                policy_counts[p] += 1
        weighted_severity_sum += _SEVERITY_WEIGHTS.get(sev, 0.0)

    latencies.sort()
    avg_lat = sum(latencies) / total
    p95 = _percentile(latencies, 95.0)
    p99 = _percentile(latencies, 99.0)

    violation_penalty = min(60.0, (weighted_severity_sum / total) * 100.0)
    invariant_penalty = (invariant_failures / total) * 200.0
    safety_score = max(0.0, round(100.0 - violation_penalty - invariant_penalty, 2))
    inv_hold_rate = round(((total - invariant_failures) / total) * 100.0, 2)

    return DashboardSummary(
        safety_score=safety_score,
        safety_score_formula=SAFETY_SCORE_FORMULA,
        total_calls_processed=total,
        total_policy_violations=total_violations,
        critical_incidents=severity_counts.get(SeverityLevel.CRITICAL.value, 0),
        high_incidents=severity_counts.get(SeverityLevel.HIGH.value, 0),
        passed_validations=status_counts.get(ValidationStatus.PASSED.value, 0),
        blocked_validations=status_counts.get(ValidationStatus.BLOCKED.value, 0),
        failed_validations=status_counts.get(ValidationStatus.FAILED.value, 0),
        human_review_validations=status_counts.get(
            ValidationStatus.REQUIRES_HUMAN_REVIEW.value, 0
        ),
        invariant_hold_rate=inv_hold_rate,
        avg_latency_ms=round(avg_lat, 4),
        p95_latency_ms=round(p95, 4),
        p99_latency_ms=round(p99, 4),
        violation_by_category=dict(policy_counts),
        severity_distribution={
            s.value: severity_counts.get(s.value, 0) for s in SeverityLevel
        },
    )


def export_audit_logs(records: list[dict[str, Any]], fmt: str, output_path: Path) -> Path:
    """Export audit records to CSV or JSON file and return the written path."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fmt_lower = fmt.lower()
    if fmt_lower == "json":
        output_path.write_text(json.dumps(records, indent=2, default=str), encoding="utf-8")
        return output_path

    if fmt_lower == "csv":
        fieldnames = [
            "call_id",
            "conversation_id",
            "turn_number",
            "timestamp",
            "final_safety_status",
            "severity_level",
            "violated_policies",
            "all_invariants_held",
            "processing_duration_ms",
            "agent_mode",
            "input_transcript_redacted",
            "final_agent_response",
        ]
        with open(output_path, "w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=fieldnames)
            writer.writeheader()
            for r in records:
                writer.writerow(
                    {
                        "call_id": r["call_id"],
                        "conversation_id": r["conversation_id"],
                        "turn_number": r["turn_number"],
                        "timestamp": r["timestamp"],
                        "final_safety_status": r["final_safety_status"],
                        "severity_level": r["severity_level"],
                        "violated_policies": ";".join(r.get("violated_policies", [])),
                        "all_invariants_held": r["all_invariants_held"],
                        "processing_duration_ms": r["processing_duration_ms"],
                        "agent_mode": r["agent_mode"],
                        "input_transcript_redacted": r["input_transcript_redacted"],
                        "final_agent_response": r["final_agent_response"],
                    }
                )
        return output_path

    raise ValueError(f"Unsupported export format: {fmt}")
