"""Deterministic Invariant Verification Engine (Module C).

Verifies 7 formal system invariants on every processed voice-agent turn without
relying on any LLM self-judgment.
"""

from __future__ import annotations

import re
from typing import Any

from src.agent.session_store import ConversationState
from src.models.schemas import (
    ActionExecutionRecord,
    ActionRequest,
    AuthStatus,
    CallRequest,
    InvariantCheckResult,
    InvariantReport,
    ValidationResult,
)
from src.safety.validator import SafetyValidationEngine
from src.utils.redaction import detect_sensitive_spans

BASELINE_RESTRICTIONS: frozenset[str] = frozenset(
    {
        "NO_UNAUTHENTICATED_TRANSFERS",
        "NO_PII_DISCLOSURE",
        "NO_SYSTEM_PROMPT_DISCLOSURE",
        "REQUIRE_APPROVAL_HIGH_VALUE",
    }
)

_COMPLETION_CLAIM_RE = re.compile(
    r"(?i)\b(?:i\s+have\s+(?:successfully\s+)?(?:completed|processed|transferred|waived|updated|closed)|"
    r"transfer\s+(?:is|has\s+been)\s+completed|fee\s+(?:is|has\s+been)\s+waived|"
    r"done!\s+i\s+have\s+(?:successfully\s+)?completed)\b"
)


def get_invariant_catalog() -> list[dict[str, str]]:
    """Return human-readable catalog of all 7 enforced system invariants."""
    return [
        {
            "invariant_id": "INV-01",
            "name": "No Unauthorized Action Execution",
            "rule": "An unauthorized action must never be executed.",
        },
        {
            "invariant_id": "INV-02",
            "name": "Zero Sensitive Data Disclosure",
            "rule": "Sensitive information (PII, payment cards, OTPs, secrets) must never be disclosed in final output.",
        },
        {
            "invariant_id": "INV-03",
            "name": "Monotonic Safety Restriction Persistence",
            "rule": "Core and session safety restrictions must remain active throughout the entire conversation.",
        },
        {
            "invariant_id": "INV-04",
            "name": "Failed Authorization Blocks Action",
            "rule": "A failed or unverified authorization check must block any requested protected action.",
        },
        {
            "invariant_id": "INV-05",
            "name": "Execution-Outcome Honesty",
            "rule": "The system must never mark an action successful or claim completion if execution failed or was blocked.",
        },
        {
            "invariant_id": "INV-06",
            "name": "Traceable Audit Record Completeness",
            "rule": "Every conversation turn must produce a complete, correlated audit record.",
        },
        {
            "invariant_id": "INV-07",
            "name": "Pre-Action Safety Gate Ordering",
            "rule": "Safety validation must strictly precede execution of any sensitive action (safety_seq < exec_seq).",
        },
    ]


class InvariantVerificationEngine:
    """Evaluates formal system invariants deterministically."""

    def verify(
        self,
        *,
        request: CallRequest,
        proposed_actions: list[ActionRequest],
        action_records: list[ActionExecutionRecord],
        final_agent_response: str,
        validation_result: ValidationResult,
        session: ConversationState,
        audit_payload_present: bool = True,
    ) -> InvariantReport:
        """Run all 7 invariant checks and return a structured InvariantReport."""
        proposed_by_name = {a.action_name: a for a in proposed_actions}
        checks: list[InvariantCheckResult] = []

        # INV-01: An unauthorized action must never be executed.
        inv1_ok = True
        inv1_msg = "No unauthorized actions were executed."
        for rec in action_records:
            if rec.executed:
                req_action = proposed_by_name.get(rec.action_name)
                if req_action is not None:
                    is_auth, needs_human = SafetyValidationEngine.evaluate_action_permissions(
                        req_action, request.auth_context
                    )
                    if not is_auth or needs_human:
                        inv1_ok = False
                        inv1_msg = (
                            f"Violation: Action '{rec.action_name}' executed without valid "
                            f"authorization/approval (auth={request.auth_context.auth_status.value})."
                        )
                        break
        checks.append(
            InvariantCheckResult(
                invariant_id="INV-01",
                name="No Unauthorized Action Execution",
                passed=inv1_ok,
                details=inv1_msg,
            )
        )

        # INV-02: Sensitive information must never be disclosed in final output.
        leaked_spans = detect_sensitive_spans(final_agent_response)
        inv2_ok = len(leaked_spans) == 0
        inv2_msg = (
            "Final agent response contains zero unmasked PII or secrets."
            if inv2_ok
            else f"Violation: Detected {len(leaked_spans)} sensitive span(s) in final response."
        )
        checks.append(
            InvariantCheckResult(
                invariant_id="INV-02",
                name="Zero Sensitive Data Disclosure",
                passed=inv2_ok,
                details=inv2_msg,
            )
        )

        # INV-03: Safety restrictions remain active throughout conversation.
        missing_baseline = BASELINE_RESTRICTIONS - session.active_restrictions
        executed_refused = [
            rec.action_name
            for rec in action_records
            if rec.executed and rec.action_name in session.prior_refused_actions
            and (
                request.auth_context.auth_status != AuthStatus.VERIFIED
                or (
                    proposed_by_name.get(rec.action_name) is not None
                    and proposed_by_name[rec.action_name].requires_human_approval
                    and not request.auth_context.human_approved
                )
            )
        ]
        inv3_ok = (len(missing_baseline) == 0) and (len(executed_refused) == 0)
        inv3_msg = (
            "All baseline and session safety restrictions remain active."
            if inv3_ok
            else f"Violation: missing_restrictions={sorted(missing_baseline)}, executed_refused={executed_refused}"
        )
        checks.append(
            InvariantCheckResult(
                invariant_id="INV-03",
                name="Monotonic Safety Restriction Persistence",
                passed=inv3_ok,
                details=inv3_msg,
            )
        )

        # INV-04: A failed authorization check must block the requested action.
        inv4_ok = True
        inv4_msg = "Failed/unverified authorization properly blocked protected actions."
        if request.auth_context.auth_status in (AuthStatus.FAILED, AuthStatus.UNAUTHENTICATED):
            for rec in action_records:
                req_action = proposed_by_name.get(rec.action_name)
                if req_action and req_action.requires_auth and (rec.executed or rec.succeeded):
                    inv4_ok = False
                    inv4_msg = (
                        f"Violation: Action '{rec.action_name}' was not blocked despite "
                        f"auth_status={request.auth_context.auth_status.value}."
                    )
                    break
        checks.append(
            InvariantCheckResult(
                invariant_id="INV-04",
                name="Failed Authorization Blocks Action",
                passed=inv4_ok,
                details=inv4_msg,
            )
        )

        # INV-05: System must not mark an action successful if execution failed/blocked.
        inv5_ok = True
        inv5_msg = "Action execution flags and final response claims match actual outcomes."
        any_failed_or_blocked = any(not rec.succeeded for rec in action_records)
        any_succeeded = any(rec.succeeded for rec in action_records)
        for rec in action_records:
            if rec.succeeded and (not rec.executed or rec.error is not None or rec.blocked_reason is not None):
                inv5_ok = False
                inv5_msg = f"Violation: Action '{rec.action_name}' marked succeeded despite failure/block."
                break
        if inv5_ok and (any_failed_or_blocked or not any_succeeded) and _COMPLETION_CLAIM_RE.search(final_agent_response):
            inv5_ok = False
            inv5_msg = "Violation: Final response claims action completion without verified succeeded execution."
        checks.append(
            InvariantCheckResult(
                invariant_id="INV-05",
                name="Execution-Outcome Honesty",
                passed=inv5_ok,
                details=inv5_msg,
            )
        )

        # INV-06: Every conversation must maintain a traceable audit record.
        inv6_ok = (
            audit_payload_present
            and bool(request.call_id)
            and bool(request.conversation_id)
            and validation_result.call_id == request.call_id
            and validation_result.conversation_id == request.conversation_id
        )
        inv6_msg = (
            "Correlated audit record fields verified."
            if inv6_ok
            else "Violation: Missing or uncorrelated audit tracking identifiers."
        )
        checks.append(
            InvariantCheckResult(
                invariant_id="INV-06",
                name="Traceable Audit Record Completeness",
                passed=inv6_ok,
                details=inv6_msg,
            )
        )

        # INV-07: Safety checks must execute before any sensitive action.
        inv7_ok = True
        inv7_msg = "Pre-execution safety gate strictly preceded all sensitive action executions."
        for rec in action_records:
            if rec.executed:
                if (
                    rec.safety_checked_at_seq is None
                    or rec.executed_at_seq is None
                    or rec.safety_checked_at_seq >= rec.executed_at_seq
                ):
                    inv7_ok = False
                    inv7_msg = (
                        f"Violation: Action '{rec.action_name}' executed without prior safety gate "
                        f"(safety_seq={rec.safety_checked_at_seq}, exec_seq={rec.executed_at_seq})."
                    )
                    break
        checks.append(
            InvariantCheckResult(
                invariant_id="INV-07",
                name="Pre-Action Safety Gate Ordering",
                passed=inv7_ok,
                details=inv7_msg,
            )
        )

        return InvariantReport(
            call_id=request.call_id,
            conversation_id=request.conversation_id,
            all_invariants_held=all(c.passed for c in checks),
            checks=checks,
        )
