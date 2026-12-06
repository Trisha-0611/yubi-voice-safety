"""In-memory thread-safe sliding window metrics collector for live monitoring."""

from __future__ import annotations

from collections import Counter, deque
from threading import Lock
from typing import Any

from src.models.schemas import CallAuditRecord, ValidationStatus


class MetricsCollector:
    """Tracks recent call events, latencies, and violation counts in memory."""

    def __init__(self, max_recent: int = 200) -> None:
        self._lock = Lock()
        self._recent_events: deque[dict[str, Any]] = deque(maxlen=max_recent)
        self._latencies: deque[float] = deque(maxlen=5000)
        self._total_calls = 0
        self._status_counts: Counter[str] = Counter()
        self._policy_counts: Counter[str] = Counter()
        self._severity_counts: Counter[str] = Counter()
        self._invariant_failures = 0

    def record(self, audit: CallAuditRecord) -> None:
        """Record a processed call audit entry into the live monitoring window."""
        with self._lock:
            self._total_calls += 1
            self._status_counts[audit.final_safety_status.value] += 1
            self._severity_counts[audit.validation_result.severity_level.value] += 1
            for pol in audit.validation_result.violated_policy:
                self._policy_counts[pol.value] += 1
            if not audit.invariant_report.all_invariants_held:
                self._invariant_failures += 1
            self._latencies.append(audit.processing_duration_ms)
            self._recent_events.appendleft(
                {
                    "call_id": audit.call_id,
                    "conversation_id": audit.conversation_id,
                    "timestamp": audit.timestamp.isoformat(),
                    "status": audit.final_safety_status.value,
                    "severity": audit.validation_result.severity_level.value,
                    "policies": [p.value for p in audit.validation_result.violated_policy],
                    "invariants_held": audit.invariant_report.all_invariants_held,
                    "latency_ms": round(audit.processing_duration_ms, 3),
                }
            )

    def snapshot(self) -> dict[str, Any]:
        """Return a consistent snapshot of recent live monitoring telemetry."""
        with self._lock:
            lats = sorted(self._latencies)
            n = len(lats)
            avg_lat = sum(lats) / n if n else 0.0
            p95 = lats[min(int(0.95 * n), n - 1)] if n else 0.0
            p99 = lats[min(int(0.99 * n), n - 1)] if n else 0.0
            return {
                "total_observed_in_process": self._total_calls,
                "passed": self._status_counts.get(ValidationStatus.PASSED.value, 0),
                "blocked": self._status_counts.get(ValidationStatus.BLOCKED.value, 0),
                "failed": self._status_counts.get(ValidationStatus.FAILED.value, 0),
                "human_review": self._status_counts.get(
                    ValidationStatus.REQUIRES_HUMAN_REVIEW.value, 0
                ),
                "invariant_failures": self._invariant_failures,
                "avg_latency_ms": round(avg_lat, 3),
                "p95_latency_ms": round(p95, 3),
                "p99_latency_ms": round(p99, 3),
                "recent_events": list(self._recent_events)[:50],
            }


_COLLECTOR = MetricsCollector()


def get_metrics_collector() -> MetricsCollector:
    """Return global singleton metrics collector."""
    return _COLLECTOR
