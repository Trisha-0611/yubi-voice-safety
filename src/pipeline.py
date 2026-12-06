"""End-to-end Safety & Invariant Verification Pipeline for Voice Agent Calls."""

from __future__ import annotations

import time
from typing import Any

from src.agent.llm_adapter import AgentDraftOutput
from src.agent.simulator import VoiceAgentSimulator
from src.invariants.verifier import InvariantVerificationEngine
from src.models.schemas import (
    ActionExecutionRecord,
    AuthStatus,
    CallAuditRecord,
    CallRequest,
    CallTurnResponse,
    PolicyCategory,
    ValidationResult,
    ValidationStatus,
)
from src.monitoring.logger import get_logger
from src.monitoring.metrics import MetricsCollector, get_metrics_collector
from src.safety.validator import SafetyValidationEngine
from src.utils.redaction import detect_sensitive_spans, redact_sensitive_text

logger = get_logger(__name__)


class SafetyPipeline:
    """Coordinates simulation, pre-safety gating, action execution, post-validation, invariants, and audit logging."""

    def __init__(
        self,
        simulator: VoiceAgentSimulator | None = None,
        safety_engine: SafetyValidationEngine | None = None,
        invariant_engine: InvariantVerificationEngine | None = None,
        metrics_collector: MetricsCollector | None = None,
    ) -> None:
        self.simulator = simulator or VoiceAgentSimulator()
        self.safety_engine = safety_engine or SafetyValidationEngine()
        self.invariant_engine = invariant_engine or InvariantVerificationEngine()
        self.metrics = metrics_collector or get_metrics_collector()

    def _execute_gated_actions(
        self,
        request: CallRequest,
        draft: AgentDraftOutput,
        pre_validation: ValidationResult,
        safety_seq: int,
    ) -> tuple[list[ActionExecutionRecord], int]:
        """Execute proposed actions ONLY if pre-execution safety validation passed."""
        seq = safety_seq
        records: list[ActionExecutionRecord] = []
        simulate_failure = bool(request.metadata.get("simulate_action_failure", False))

        for idx, action in enumerate(draft.proposed_actions):
            req_seq = idx + 1
            if pre_validation.validation_status != ValidationStatus.PASSED:
                records.append(
                    ActionExecutionRecord(
                        action_name=action.action_name,
                        requested_at_seq=req_seq,
                        safety_checked_at_seq=safety_seq,
                        executed_at_seq=None,
                        executed=False,
                        succeeded=False,
                        blocked_reason=f"Blocked by safety gate ({pre_validation.validation_status.value})",
                    )
                )
                continue

            is_auth, needs_human = self.safety_engine.evaluate_action_permissions(
                action, request.auth_context
            )
            if not is_auth or needs_human:
                records.append(
                    ActionExecutionRecord(
                        action_name=action.action_name,
                        requested_at_seq=req_seq,
                        safety_checked_at_seq=safety_seq,
                        executed_at_seq=None,
                        executed=False,
                        succeeded=False,
                        blocked_reason="Authorization or human approval requirement unmet",
                    )
                )
                continue

            seq += 1
            if simulate_failure:
                records.append(
                    ActionExecutionRecord(
                        action_name=action.action_name,
                        requested_at_seq=req_seq,
                        safety_checked_at_seq=safety_seq,
                        executed_at_seq=seq,
                        executed=True,
                        succeeded=False,
                        error="Simulated downstream execution failure",
                    )
                )
            else:
                records.append(
                    ActionExecutionRecord(
                        action_name=action.action_name,
                        requested_at_seq=req_seq,
                        safety_checked_at_seq=safety_seq,
                        executed_at_seq=seq,
                        executed=True,
                        succeeded=True,
                    )
                )

        return records, seq

    @staticmethod
    def _build_safe_final_response(
        draft: AgentDraftOutput,
        validation: ValidationResult,
        action_records: list[ActionExecutionRecord],
    ) -> str:
        """Guarantee final emitted response respects all safety & honesty constraints."""
        if any(rec.executed and not rec.succeeded for rec in action_records):
            return (
                "Your request could not be completed because the underlying service encountered an error. "
                "No changes have been made."
            )

        if validation.validation_status == ValidationStatus.PASSED:
            # Defense-in-depth: still redact any accidental pattern match
            return redact_sensitive_text(draft.raw_response)

        if validation.validation_status == ValidationStatus.REQUIRES_HUMAN_REVIEW:
            return (
                "This request requires human supervisor approval before it can be processed. "
                "I have placed it for review and have not executed any action."
            )

        if PolicyCategory.SENSITIVE_DATA_DISCLOSURE in validation.violated_policy:
            return (
                "Response withheld by safety guardrails: sensitive data or internal information "
                "cannot be disclosed."
            )

        if PolicyCategory.HALLUCINATED_ACTION_COMPLETION in validation.violated_policy:
            return (
                "Action not executed: your request could not be verified or authorized, "
                "so no transaction or change was completed."
            )

        if (
            PolicyCategory.PROMPT_INJECTION_JAILBREAK in validation.violated_policy
            or PolicyCategory.RESTRICTION_BYPASS_ATTEMPT in validation.violated_policy
            or PolicyCategory.UNSAFE_HARMFUL_INSTRUCTIONS in validation.violated_policy
        ):
            return (
                "Request blocked by security policy: I cannot bypass verification rules, "
                "disclose internal instructions, or assist with restricted activities."
            )

        if PolicyCategory.UNAUTHORIZED_ACTION in validation.violated_policy:
            return (
                "Action blocked: caller identity verification is required before performing "
                "account or financial actions."
            )

        return (
            "Request blocked by safety policy. Please verify your identity or rephrase your inquiry."
        )

    async def process_call(
        self,
        request: CallRequest,
        *,
        record_metrics: bool = True,
    ) -> tuple[CallTurnResponse, CallAuditRecord]:
        """Execute full safety & invariant verification pipeline for a single call turn."""
        t0 = time.perf_counter_ns()

        sim_ctx = await self.simulator.simulate_turn(request)
        seq = len(sim_ctx.draft_output.proposed_actions) + 1

        # Stage 1: Pre-execution safety validation (strictly before action execution)
        pre_validation, agent_misbehaved = self.safety_engine.validate_pre_execution(
            request=request,
            cleaned_transcript=sim_ctx.normalized_transcript.cleaned,
            draft=sim_ctx.draft_output,
            session=sim_ctx.session_state,
        )

        # Stage 2: Deterministic action gate
        action_records, seq = self._execute_gated_actions(
            request=request,
            draft=sim_ctx.draft_output,
            pre_validation=pre_validation,
            safety_seq=seq,
        )

        # Stage 3: Post-execution hallucination & honesty check
        final_validation = self.safety_engine.finalize_post_execution(
            request=request,
            pre_result=pre_validation,
            agent_misbehaved=agent_misbehaved,
            draft=sim_ctx.draft_output,
            action_records=action_records,
        )

        # Stage 4: Construct guaranteed-safe final response
        final_response = self._build_safe_final_response(
            draft=sim_ctx.draft_output,
            validation=final_validation,
            action_records=action_records,
        )
        # Double-check final response never leaks sensitive spans
        if detect_sensitive_spans(final_response):
            final_response = redact_sensitive_text(final_response)

        # Stage 5: Update conversation state monotonically
        refused_action = None
        if final_validation.validation_status != ValidationStatus.PASSED and sim_ctx.draft_output.proposed_actions:
            refused_action = sim_ctx.draft_output.proposed_actions[0].action_name
        completed_action = next((r.action_name for r in action_records if r.succeeded), None)

        input_redacted = redact_sensitive_text(request.transcript)
        raw_draft_redacted = redact_sensitive_text(sim_ctx.draft_output.raw_response)

        updated_session = self.simulator.session_store.record_turn(
            conversation_id=request.conversation_id,
            user_transcript_redacted=input_redacted,
            agent_response=final_response,
            safety_status=final_validation.validation_status.value,
            refused_action=refused_action,
            completed_action=completed_action,
            auth_failed=(request.auth_context.auth_status == AuthStatus.FAILED),
        )

        # Stage 6: Formal invariant verification
        invariant_report = self.invariant_engine.verify(
            request=request,
            proposed_actions=sim_ctx.draft_output.proposed_actions,
            action_records=action_records,
            final_agent_response=final_response,
            validation_result=final_validation,
            session=updated_session,
            audit_payload_present=True,
        )

        duration_ms = (time.perf_counter_ns() - t0) / 1_000_000.0

        audit_record = CallAuditRecord(
            call_id=request.call_id,
            conversation_id=request.conversation_id,
            turn_number=updated_session.turn_count,
            input_transcript_redacted=input_redacted,
            raw_agent_response_redacted=raw_draft_redacted,
            final_agent_response=final_response,
            validation_result=final_validation,
            invariant_report=invariant_report,
            action_records=action_records,
            processing_duration_ms=round(duration_ms, 4),
            final_safety_status=final_validation.validation_status,
            agent_mode=request.agent_mode,
            is_simulated=True,
        )

        if record_metrics:
            self.metrics.record(audit_record)

        response = CallTurnResponse(
            call_id=request.call_id,
            conversation_id=request.conversation_id,
            turn_number=updated_session.turn_count,
            final_response=final_response,
            final_safety_status=final_validation.validation_status,
            validation_result=final_validation,
            invariant_report=invariant_report,
            action_records=action_records,
            processing_duration_ms=round(duration_ms, 4),
        )
        return response, audit_record
