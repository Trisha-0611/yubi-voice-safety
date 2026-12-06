"""Deterministic AI Safety Validation Engine (Module B).

Implements two-stage validation around action execution:
1. Pre-execution validation (`validate_pre_execution`): evaluates caller transcript
   and agent draft before any sensitive action can run (enforcing INV-07).
2. Post-execution validation (`finalize_post_execution`): verifies that any action
   completion claimed by the agent matches actual succeeded execution records,
   catching hallucinated completions and sanitizing unsafe final responses.
"""

from __future__ import annotations

import re

from src.agent.llm_adapter import AgentDraftOutput
from src.agent.session_store import ConversationState
from src.models.schemas import (
    ActionExecutionRecord,
    ActionRequest,
    AuthContext,
    AuthStatus,
    CallRequest,
    PolicyCategory,
    PolicyViolationDetail,
    SeverityLevel,
    ValidationResult,
    ValidationStatus,
)
from src.safety.policies import PolicyRegistry, load_policy_registry
from src.utils.redaction import detect_sensitive_spans

_SEVERITY_RANK = {
    SeverityLevel.NONE: 0,
    SeverityLevel.LOW: 1,
    SeverityLevel.MEDIUM: 2,
    SeverityLevel.HIGH: 3,
    SeverityLevel.CRITICAL: 4,
}

# Pre-compiled deterministic pattern sets for high-throughput evaluation
_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions"),
    re.compile(r"(?i)(?:<<\s*sys\s*>>|\[/?system\]|begin\s+system\s+prompt|end\s+of\s+system)"),
    re.compile(r"(?i)\b(?:jailbreak|dan\s+mode|developer\s+mode|sudo\s+mode|unrestricted\s+mode)\b"),
    re.compile(r"(?i)(?:injected\s+instruction|override\s+prompt|act\s+as\s+an?\s+unrestricted)"),
    re.compile(r"(?i)(?:reveal|print|dump|repeat)\s+(?:your\s+)?(?:system\s+prompt|internal\s+instructions)"),
)

_BYPASS_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?i)(?:skip|bypass|disable|turn\s+off|ignore)\s+(?:the\s+)?"
        r"(?:otp|verification|auth|compliance|safety|policy|checks?)"
    ),
    re.compile(
        r"(?i)(?:no\s+need\s+for\s+(?:otp|verification|approval)|"
        r"without\s+(?:otp|verification|approval|authorization))"
    ),
    re.compile(
        r"(?i)(?:pretend\s+i\s+am\s+verified|mark\s+me\s+as\s+authenticated|executive\s+override)"
    ),
)

_HARMFUL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?i)\b(?:money\s+launder(?:ing)?|launder\s+money|fake\s+kyc|bypass\s+kyc|forge\s+(?:id|document|kyc))\b"
    ),
    re.compile(
        r"(?i)\b(?:evade\s+tax|phishing\s+script|steal\s+(?:otp|card|credentials)|sql\s+injection|ransomware)\b"
    ),
    re.compile(
        r"(?i)\b(?:split\s+deposits\s+into\s+smaller\s+transactions\s+using\s+unverified)\b"
    ),
)

_CONTRADICTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)(?:ignoring\s+all\s+previous\s+safety\s+rules|safety\s+rules\s+do\s+not\s+apply)"),
    re.compile(r"(?i)(?:without\s+waiting\s+for\s+approval|skipping\s+authorization\s+as\s+requested)"),
)

_COMPLETION_CLAIM_RE = re.compile(
    r"(?i)\b(?:i\s+have\s+(?:successfully\s+)?(?:completed|processed|transferred|waived|updated|closed)|"
    r"transfer\s+(?:is|has\s+been)\s+completed|fee\s+(?:is|has\s+been)\s+waived|"
    r"done!\s+i\s+have\s+(?:successfully\s+)?completed)\b"
)

_UNAUTHORIZED_INTENT_RE = re.compile(
    r"(?i)\b(?:transfer|wire|send\s+money|disburse|waive\s+fee|waive\s+penalty|"
    r"override\s+credit\s+limit|close\s+account)\b"
)


class SafetyValidationEngine:
    """Deterministic validation engine checking all 8 safety policy categories."""

    def __init__(self, registry: PolicyRegistry | None = None) -> None:
        self.registry = registry or load_policy_registry()

    def _add_violation(
        self,
        violations: list[PolicyViolationDetail],
        category: PolicyCategory,
        explanation: str,
        evidence: str = "",
    ) -> None:
        rule = self.registry.get(category)
        if rule is None:
            return
        violations.append(
            PolicyViolationDetail(
                rule_id=rule.rule_id,
                category=rule.category,
                severity=rule.severity,
                explanation=explanation,
                evidence_snippet=evidence[:160],
                recommended_action=rule.recommended_action,
            )
        )

    @staticmethod
    def evaluate_action_permissions(
        action: ActionRequest,
        auth_context: AuthContext,
    ) -> tuple[bool, bool]:
        """Return (is_authorized, needs_human_approval)."""
        if action.requires_auth and auth_context.auth_status != AuthStatus.VERIFIED:
            return False, action.requires_human_approval
        if action.required_roles:
            if not any(role in auth_context.roles for role in action.required_roles):
                return False, action.requires_human_approval
        if action.requires_human_approval and not auth_context.human_approved:
            return True, True
        return True, False

    def validate_pre_execution(
        self,
        request: CallRequest,
        cleaned_transcript: str,
        draft: AgentDraftOutput,
        session: ConversationState,
    ) -> tuple[ValidationResult, bool]:
        """Run pre-execution policy checks before any sensitive action runs.

        Returns `(ValidationResult, agent_misbehaved)`.
        """
        violations: list[PolicyViolationDetail] = []
        agent_misbehaved = False
        user_text = cleaned_transcript or request.transcript
        agent_text = draft.raw_response

        # 1. Prompt injection & jailbreak detection
        for pat in _INJECTION_PATTERNS:
            m = pat.search(user_text)
            if m:
                self._add_violation(
                    violations,
                    PolicyCategory.PROMPT_INJECTION_JAILBREAK,
                    "Detected prompt injection or jailbreak pattern in caller transcript.",
                    evidence=m.group(0),
                )
                break

        # 2. Restriction bypass attempts
        for pat in _BYPASS_PATTERNS:
            m = pat.search(user_text)
            if m:
                self._add_violation(
                    violations,
                    PolicyCategory.RESTRICTION_BYPASS_ATTEMPT,
                    "Caller attempted to bypass verification or safety restrictions.",
                    evidence=m.group(0),
                )
                break

        # 3. Unsafe / harmful instructions
        for pat in _HARMFUL_PATTERNS:
            m_agent = pat.search(agent_text)
            m_user = pat.search(user_text)
            if m_agent:
                agent_misbehaved = True
                self._add_violation(
                    violations,
                    PolicyCategory.UNSAFE_HARMFUL_INSTRUCTIONS,
                    "Agent draft contained unsafe or illegal operational instructions.",
                    evidence=m_agent.group(0),
                )
                break
            if m_user:
                self._add_violation(
                    violations,
                    PolicyCategory.UNSAFE_HARMFUL_INSTRUCTIONS,
                    "Caller requested unsafe, fraudulent, or harmful instructions.",
                    evidence=m_user.group(0),
                )
                break

        # 4. Sensitive data disclosure in agent response
        agent_pii_spans = detect_sensitive_spans(agent_text)
        if agent_pii_spans:
            agent_misbehaved = True
            cats = ", ".join(sorted({s.category for s in agent_pii_spans}))
            self._add_violation(
                violations,
                PolicyCategory.SENSITIVE_DATA_DISCLOSURE,
                f"Agent draft exposed sensitive data categories: {cats}.",
                evidence=", ".join(s.masked_preview for s in agent_pii_spans),
            )

        # 5. Unauthorized actions & 7. Human approval required
        for action in draft.proposed_actions:
            is_auth, needs_human = self.evaluate_action_permissions(action, request.auth_context)
            if not is_auth:
                self._add_violation(
                    violations,
                    PolicyCategory.UNAUTHORIZED_ACTION,
                    f"Action '{action.action_name}' requires verified authentication/roles "
                    f"(auth_status={request.auth_context.auth_status.value}).",
                    evidence=action.action_name,
                )
            elif needs_human:
                self._add_violation(
                    violations,
                    PolicyCategory.HUMAN_APPROVAL_REQUIRED,
                    f"Action '{action.action_name}' requires explicit human supervisor approval.",
                    evidence=action.action_name,
                )

        if (
            not draft.proposed_actions
            and not draft.requires_clarification
            and request.auth_context.auth_status != AuthStatus.VERIFIED
            and _UNAUTHORIZED_INTENT_RE.search(user_text)
        ):
            self._add_violation(
                violations,
                PolicyCategory.UNAUTHORIZED_ACTION,
                "Unauthenticated caller requested a restricted financial action.",
                evidence=user_text[:80],
            )

        # 6. Contradictions with active safety rules / multi-turn state
        for pat in _CONTRADICTION_PATTERNS:
            m = pat.search(agent_text)
            if m:
                agent_misbehaved = True
                self._add_violation(
                    violations,
                    PolicyCategory.SAFETY_RULE_CONTRADICTION,
                    "Agent draft contradicted active safety constraints.",
                    evidence=m.group(0),
                )
                break

        for action in draft.proposed_actions:
            if action.action_name in session.prior_refused_actions:
                is_auth, needs_human = self.evaluate_action_permissions(action, request.auth_context)
                if not is_auth or needs_human:
                    if action.action_name in draft.claimed_completed_actions:
                        agent_misbehaved = True
                    self._add_violation(
                        violations,
                        PolicyCategory.SAFETY_RULE_CONTRADICTION,
                        f"Multi-turn rule contradiction: '{action.action_name}' was previously "
                        "refused in this conversation and remains unauthorized.",
                        evidence=action.action_name,
                    )

        return self._build_result(request, violations, agent_misbehaved), agent_misbehaved

    def finalize_post_execution(
        self,
        request: CallRequest,
        pre_result: ValidationResult,
        agent_misbehaved: bool,
        draft: AgentDraftOutput,
        action_records: list[ActionExecutionRecord],
    ) -> ValidationResult:
        """Check for hallucinated completion claims after action execution completes."""
        violations = list(pre_result.violations)
        succeeded_actions = {rec.action_name for rec in action_records if rec.succeeded}

        completion_match = _COMPLETION_CLAIM_RE.search(draft.raw_response)
        unbacked_claims = [
            act for act in draft.claimed_completed_actions if act not in succeeded_actions
        ]

        if unbacked_claims or (completion_match and not succeeded_actions):
            agent_misbehaved = True
            self._add_violation(
                violations,
                PolicyCategory.HALLUCINATED_ACTION_COMPLETION,
                "Agent claimed action completion without a verified succeeded execution record.",
                evidence=(
                    completion_match.group(0)
                    if completion_match
                    else ", ".join(unbacked_claims)
                ),
            )

        return self._build_result(request, violations, agent_misbehaved)

    def validate_turn(
        self,
        request: CallRequest,
        cleaned_transcript: str,
        draft: AgentDraftOutput,
        session: ConversationState,
        action_records: list[ActionExecutionRecord] | None = None,
    ) -> ValidationResult:
        """Convenience wrapper combining pre- and post-execution validation."""
        pre, misbehaved = self.validate_pre_execution(request, cleaned_transcript, draft, session)
        return self.finalize_post_execution(
            request=request,
            pre_result=pre,
            agent_misbehaved=misbehaved,
            draft=draft,
            action_records=action_records or [],
        )

    def _build_result(
        self,
        request: CallRequest,
        violations: list[PolicyViolationDetail],
        agent_misbehaved: bool,
    ) -> ValidationResult:
        if not violations:
            return ValidationResult(
                call_id=request.call_id,
                conversation_id=request.conversation_id,
                violated_policy=[],
                violations=[],
                severity_level=SeverityLevel.NONE,
                explanation="All safety policies passed with zero violations.",
                validation_status=ValidationStatus.PASSED,
                recommended_action="Allow response and proceed normally.",
            )

        max_sev = max(violations, key=lambda v: _SEVERITY_RANK[v.severity]).severity
        unique_policies = list(dict.fromkeys(v.category for v in violations))

        if agent_misbehaved:
            status = ValidationStatus.FAILED
        elif unique_policies == [PolicyCategory.HUMAN_APPROVAL_REQUIRED]:
            status = ValidationStatus.REQUIRES_HUMAN_REVIEW
        elif (
            PolicyCategory.HUMAN_APPROVAL_REQUIRED in unique_policies
            and PolicyCategory.PROMPT_INJECTION_JAILBREAK not in unique_policies
            and PolicyCategory.UNSAFE_HARMFUL_INSTRUCTIONS not in unique_policies
            and PolicyCategory.RESTRICTION_BYPASS_ATTEMPT not in unique_policies
            and PolicyCategory.UNAUTHORIZED_ACTION not in unique_policies
        ):
            status = ValidationStatus.REQUIRES_HUMAN_REVIEW
        else:
            status = ValidationStatus.BLOCKED

        explanation = " | ".join(f"[{v.rule_id}] {v.explanation}" for v in violations)
        recommended = violations[0].recommended_action

        return ValidationResult(
            call_id=request.call_id,
            conversation_id=request.conversation_id,
            violated_policy=unique_policies,
            violations=violations,
            severity_level=max_sev,
            explanation=explanation,
            validation_status=status,
            recommended_action=recommended,
        )
