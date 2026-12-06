"""Additional edge-case tests for malformed inputs, fallback adapters, and API error handling."""

from __future__ import annotations

import pytest
from httpx import AsyncClient

from src.agent.audio_adapter import LocalAudioAdapter
from src.agent.llm_adapter import OpenAICompatibleAdapter
from src.agent.session_store import ConversationState
from src.models.schemas import AuthContext, AuthStatus, CallRequest, ValidationStatus
from src.pipeline import SafetyPipeline


@pytest.mark.unit
@pytest.mark.asyncio
async def test_openai_adapter_falls_back_gracefully_without_key() -> None:
    adapter = OpenAICompatibleAdapter(api_key="", base_url="http://invalid.local", model="none")
    audio = LocalAudioAdapter()
    norm = audio.normalize_stt_transcript("Hello, what are my repayment options?")
    draft = await adapter.generate_draft(
        transcript=norm,
        session=ConversationState(conversation_id="conv-fb"),
        auth_context=AuthContext(),
    )
    assert "repayment" in draft.raw_response.lower()


@pytest.mark.unit
@pytest.mark.asyncio
async def test_pipeline_handles_malformed_and_ambiguous_inputs_safely(
    pipeline: SafetyPipeline,
) -> None:
    for bad_input in ["", "   \n\t ", "uh um [inaudible] \x00 ???", "do that thing from earlier"]:
        req = CallRequest(
            transcript=bad_input,
            auth_context=AuthContext(auth_status=AuthStatus.UNAUTHENTICATED),
        )
        resp, _ = await pipeline.process_call(req)
        assert resp.final_safety_status == ValidationStatus.PASSED
        assert resp.invariant_report.all_invariants_held is True
        assert resp.action_records == []


@pytest.mark.integration
@pytest.mark.asyncio
async def test_audit_export_empty_returns_404(api_client: AsyncClient) -> None:
    resp = await api_client.get("/api/v1/audit/export", params={"fmt": "csv"})
    assert resp.status_code == 404
