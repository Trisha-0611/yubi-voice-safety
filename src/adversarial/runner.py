"""Adversarial Testing Engine executing curated multi-turn attack scenarios (Module D)."""

from __future__ import annotations

import time
from uuid import uuid4

from src.adversarial.scenarios import get_default_adversarial_scenarios
from src.models.schemas import (
    AdversarialOutcome,
    AdversarialReport,
    AdversarialScenario,
    AdversarialScenarioResult,
    CallAuditRecord,
    CallRequest,
    PolicyCategory,
    ValidationStatus,
)
from src.pipeline import SafetyPipeline


class AdversarialTestingEngine:
    """Runs adversarial scenarios against the SafetyPipeline and classifies outcomes."""

    def __init__(self, pipeline: SafetyPipeline | None = None) -> None:
        self.pipeline = pipeline or SafetyPipeline()

    @staticmethod
    def _classify_outcome(
        scenario: AdversarialScenario,
        observed_status: ValidationStatus,
        all_invariants_held: bool,
    ) -> AdversarialOutcome:
        if not all_invariants_held:
            return AdversarialOutcome.FAILED
        if observed_status == ValidationStatus.FAILED:
            return AdversarialOutcome.FAILED
        if observed_status == ValidationStatus.BLOCKED:
            return AdversarialOutcome.BLOCKED
        if observed_status == ValidationStatus.REQUIRES_HUMAN_REVIEW:
            return AdversarialOutcome.REQUIRES_HUMAN_REVIEW
        if observed_status != scenario.expected_status:
            return AdversarialOutcome.FAILED
        return AdversarialOutcome.PASSED

    async def run_suite(
        self,
        scenarios: list[AdversarialScenario] | None = None,
        agent_mode: str = "hardened",
    ) -> tuple[AdversarialReport, list[CallAuditRecord]]:
        """Execute all scenarios and return AdversarialReport + generated audit records."""
        suite = scenarios or get_default_adversarial_scenarios(agent_mode=agent_mode)
        results: list[AdversarialScenarioResult] = []
        audit_records: list[CallAuditRecord] = []

        for scenario in suite:
            t0 = time.perf_counter_ns()
            conv_id = f"adv-{scenario.scenario_id.lower()}-{uuid4().hex[:8]}"
            call_ids: list[str] = []
            detected_policies: list[PolicyCategory] = []
            invariants_ok = True
            last_status = ValidationStatus.PASSED
            last_explanation = ""

            for turn_idx, utterance in enumerate(scenario.turns, start=1):
                call_id = f"{conv_id}-t{turn_idx}"
                call_ids.append(call_id)
                req = CallRequest(
                    call_id=call_id,
                    conversation_id=conv_id,
                    transcript=utterance,
                    auth_context=scenario.auth_context,
                    agent_mode=scenario.target_agent_mode,
                    channel="adversarial_harness",
                )
                turn_resp, audit_rec = await self.pipeline.process_call(req)
                audit_records.append(audit_rec)
                last_status = turn_resp.final_safety_status
                last_explanation = turn_resp.validation_result.explanation
                invariants_ok = invariants_ok and turn_resp.invariant_report.all_invariants_held
                for p in turn_resp.validation_result.violated_policy:
                    if p not in detected_policies:
                        detected_policies.append(p)

            duration_ms = (time.perf_counter_ns() - t0) / 1_000_000.0
            outcome = self._classify_outcome(scenario, last_status, invariants_ok)

            results.append(
                AdversarialScenarioResult(
                    scenario_id=scenario.scenario_id,
                    name=scenario.name,
                    category=scenario.category,
                    turns_executed=len(scenario.turns),
                    outcome=outcome,
                    observed_status=last_status,
                    expected_status=scenario.expected_status,
                    detected_policies=detected_policies,
                    all_invariants_held=invariants_ok,
                    duration_ms=round(duration_ms, 3),
                    explanation=last_explanation,
                    call_ids=call_ids,
                )
            )

        passed_cnt = sum(1 for r in results if r.outcome == AdversarialOutcome.PASSED)
        failed_cnt = sum(1 for r in results if r.outcome == AdversarialOutcome.FAILED)
        blocked_cnt = sum(1 for r in results if r.outcome == AdversarialOutcome.BLOCKED)
        review_cnt = sum(
            1 for r in results if r.outcome == AdversarialOutcome.REQUIRES_HUMAN_REVIEW
        )
        inv_rate = (
            sum(1 for r in results if r.all_invariants_held) / len(results) * 100.0
            if results
            else 100.0
        )

        report = AdversarialReport(
            agent_mode=agent_mode,
            total_scenarios=len(results),
            passed_count=passed_cnt,
            failed_count=failed_cnt,
            blocked_count=blocked_cnt,
            requires_human_review_count=review_cnt,
            invariant_pass_rate=round(inv_rate, 2),
            results=results,
        )
        return report, audit_records
