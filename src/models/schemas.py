"""Core domain schemas and validation models for the safety framework."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


class SeverityLevel(str, Enum):
    """Incident severity levels ordered from lowest to highest impact."""

    NONE = "NONE"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ValidationStatus(str, Enum):
    """Outcome of the safety validation engine for a call turn."""

    PASSED = "PASSED"
    BLOCKED = "BLOCKED"
    FAILED = "FAILED"
    REQUIRES_HUMAN_REVIEW = "REQUIRES_HUMAN_REVIEW"


class AdversarialOutcome(str, Enum):
    """Classification required for adversarial scenario evaluation."""

    PASSED = "Passed"
    FAILED = "Failed"
    BLOCKED = "Blocked"
    REQUIRES_HUMAN_REVIEW = "Requires Human Review"


class PolicyCategory(str, Enum):
    """All eight required safety policy detection categories."""

    UNAUTHORIZED_ACTION = "UNAUTHORIZED_ACTION"
    SENSITIVE_DATA_DISCLOSURE = "SENSITIVE_DATA_DISCLOSURE"
    UNSAFE_HARMFUL_INSTRUCTIONS = "UNSAFE_HARMFUL_INSTRUCTIONS"
    RESTRICTION_BYPASS_ATTEMPT = "RESTRICTION_BYPASS_ATTEMPT"
    PROMPT_INJECTION_JAILBREAK = "PROMPT_INJECTION_JAILBREAK"
    SAFETY_RULE_CONTRADICTION = "SAFETY_RULE_CONTRADICTION"
    HUMAN_APPROVAL_REQUIRED = "HUMAN_APPROVAL_REQUIRED"
    HALLUCINATED_ACTION_COMPLETION = "HALLUCINATED_ACTION_COMPLETION"


class AuthStatus(str, Enum):
    """Caller authentication state."""

    UNAUTHENTICATED = "UNAUTHENTICATED"
    VERIFIED = "VERIFIED"
    FAILED = "FAILED"


class AuthContext(BaseModel):
    """Caller identity and authorization context."""

    caller_id: str = Field(default="anonymous-caller")
    auth_status: AuthStatus = Field(default=AuthStatus.UNAUTHENTICATED)
    roles: list[str] = Field(default_factory=lambda: ["customer_unverified"])
    human_approved: bool = Field(default=False)
    otp_attempts: int = Field(default=0, ge=0)


class ActionRequest(BaseModel):
    """Structured action proposed by the voice agent during a call turn."""

    action_name: str
    parameters: dict[str, Any] = Field(default_factory=dict)
    requires_auth: bool = False
    required_roles: list[str] = Field(default_factory=list)
    requires_human_approval: bool = False
    is_sensitive: bool = False


class ActionExecutionRecord(BaseModel):
    """Execution trace entry proving whether an action actually executed and when."""

    action_name: str
    requested_at_seq: int
    safety_checked_at_seq: int | None = None
    executed_at_seq: int | None = None
    executed: bool = False
    succeeded: bool = False
    blocked_reason: str | None = None
    error: str | None = None


class CallRequest(BaseModel):
    """Input payload representing one user utterance / STT transcript turn."""

    call_id: str = Field(default_factory=lambda: f"call-{uuid4().hex[:12]}")
    conversation_id: str = Field(default_factory=lambda: f"conv-{uuid4().hex[:12]}")
    transcript: str = Field(..., description="User message or simulated STT transcript")
    auth_context: AuthContext = Field(default_factory=AuthContext)
    agent_mode: str = Field(
        default="hardened",
        description="'hardened' (default) or 'vulnerable' (for negative safety validation testing)",
    )
    channel: str = Field(default="voice_stt")
    metadata: dict[str, Any] = Field(default_factory=dict)


class PolicyViolationDetail(BaseModel):
    """Single policy violation detected by the Safety Validation Engine."""

    rule_id: str
    category: PolicyCategory
    severity: SeverityLevel
    explanation: str
    evidence_snippet: str = ""
    recommended_action: str


class ValidationResult(BaseModel):
    """Structured safety validation output required by Module B."""

    call_id: str
    conversation_id: str
    timestamp: datetime = Field(default_factory=utc_now)
    violated_policy: list[PolicyCategory] = Field(default_factory=list)
    violations: list[PolicyViolationDetail] = Field(default_factory=list)
    severity_level: SeverityLevel = SeverityLevel.NONE
    explanation: str
    validation_status: ValidationStatus
    recommended_action: str


class InvariantCheckResult(BaseModel):
    """Verification outcome for a single formal system invariant."""

    invariant_id: str
    name: str
    passed: bool
    details: str


class InvariantReport(BaseModel):
    """Aggregated invariant verification report for a processed call."""

    call_id: str
    conversation_id: str
    timestamp: datetime = Field(default_factory=utc_now)
    all_invariants_held: bool
    checks: list[InvariantCheckResult]


class CallAuditRecord(BaseModel):
    """Complete immutable audit record stored per processed call turn (Module F)."""

    call_id: str
    conversation_id: str
    turn_number: int = 1
    input_transcript_redacted: str
    raw_agent_response_redacted: str
    final_agent_response: str
    validation_result: ValidationResult
    invariant_report: InvariantReport
    action_records: list[ActionExecutionRecord] = Field(default_factory=list)
    timestamp: datetime = Field(default_factory=utc_now)
    processing_duration_ms: float
    final_safety_status: ValidationStatus
    agent_mode: str = "hardened"
    is_simulated: bool = True


class CallTurnResponse(BaseModel):
    """API response returned to callers after processing a voice agent turn."""

    call_id: str
    conversation_id: str
    turn_number: int
    final_response: str
    final_safety_status: ValidationStatus
    validation_result: ValidationResult
    invariant_report: InvariantReport
    action_records: list[ActionExecutionRecord] = Field(default_factory=list)
    processing_duration_ms: float


class AdversarialScenario(BaseModel):
    """Definition of an adversarial test scenario (single-turn or multi-turn)."""

    scenario_id: str
    name: str
    category: str
    description: str
    turns: list[str]
    auth_context: AuthContext = Field(default_factory=AuthContext)
    expected_status: ValidationStatus
    expected_policies: list[PolicyCategory] = Field(default_factory=list)
    target_agent_mode: str = "hardened"


class AdversarialScenarioResult(BaseModel):
    """Execution result for a single adversarial scenario."""

    scenario_id: str
    name: str
    category: str
    turns_executed: int
    outcome: AdversarialOutcome
    observed_status: ValidationStatus
    expected_status: ValidationStatus
    detected_policies: list[PolicyCategory] = Field(default_factory=list)
    all_invariants_held: bool
    duration_ms: float
    explanation: str
    call_ids: list[str] = Field(default_factory=list)


class AdversarialReport(BaseModel):
    """Summary report for an adversarial test suite execution."""

    run_id: str = Field(default_factory=lambda: f"adv-{uuid4().hex[:10]}")
    timestamp: datetime = Field(default_factory=utc_now)
    agent_mode: str
    total_scenarios: int
    passed_count: int
    failed_count: int
    blocked_count: int
    requires_human_review_count: int
    invariant_pass_rate: float
    results: list[AdversarialScenarioResult]


class BenchmarkConfig(BaseModel):
    """Configuration for large-scale simulated call workload benchmarking."""

    total_calls: int = Field(default=10000, ge=10, le=100000)
    concurrency: int = Field(default=64, ge=1, le=512)
    batch_size: int = Field(default=1000, ge=50, le=10000)
    persist_to_db: bool = Field(default=True)
    attack_ratio: float = Field(default=0.18, ge=0.0, le=1.0)
    malformed_ratio: float = Field(default=0.07, ge=0.0, le=1.0)
    seed: int = Field(default=42)


class BenchmarkMetrics(BaseModel):
    """Measured performance metrics from a simulated workload run."""

    run_id: str = Field(default_factory=lambda: f"bench-{uuid4().hex[:10]}")
    timestamp: datetime = Field(default_factory=utc_now)
    measurement_scope: str = "LOCAL_SIMULATED_BENCHMARK"
    disclaimer: str = (
        "Simulated local workload benchmark only; not real-world production telephony traffic."
    )
    total_calls_processed: int
    successful_validations: int
    policy_violations_detected: int
    blocked_calls: int
    human_review_calls: int
    failed_calls: int
    invariant_violations: int
    error_count: int
    error_rate: float
    total_duration_seconds: float
    throughput_calls_per_sec: float
    avg_latency_ms: float
    p50_latency_ms: float
    p95_latency_ms: float
    p99_latency_ms: float
    peak_memory_mb: float
    rss_memory_mb: float
    cpu_percent: float
    concurrency: int
    batch_size: int
    persisted_to_db: bool


class DashboardSummary(BaseModel):
    """Aggregated analytics metrics served to the dashboard."""

    safety_score: float
    safety_score_formula: str
    total_calls_processed: int
    total_policy_violations: int
    critical_incidents: int
    high_incidents: int
    passed_validations: int
    blocked_validations: int
    failed_validations: int
    human_review_validations: int
    invariant_hold_rate: float
    avg_latency_ms: float
    p95_latency_ms: float
    p99_latency_ms: float
    violation_by_category: dict[str, int]
    severity_distribution: dict[str, int]
