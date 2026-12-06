"""Voice Agent Simulator coordinating audio normalization, context, and action gating."""

from __future__ import annotations

from dataclasses import dataclass

from src.agent.audio_adapter import LocalAudioAdapter, NormalizedTranscript
from src.agent.llm_adapter import AgentDraftOutput, LLMAdapter, create_llm_adapter
from src.agent.session_store import ConversationSessionStore, ConversationState
from src.models.schemas import AuthContext, CallRequest


@dataclass
class SimulationContext:
    """Intermediate simulation output handed to the Safety & Invariant pipeline."""

    call_request: CallRequest
    normalized_transcript: NormalizedTranscript
    session_state: ConversationState
    draft_output: AgentDraftOutput


class VoiceAgentSimulator:
    """Simulates multi-turn voice-agent interactions locally or via LLM adapter."""

    def __init__(
        self,
        llm_adapter: LLMAdapter | None = None,
        audio_adapter: LocalAudioAdapter | None = None,
        session_store: ConversationSessionStore | None = None,
    ) -> None:
        self.llm_adapter = llm_adapter or create_llm_adapter()
        self.audio_adapter = audio_adapter or LocalAudioAdapter()
        self.session_store = session_store or ConversationSessionStore()

    async def simulate_turn(self, request: CallRequest) -> SimulationContext:
        """Normalize transcript, retrieve conversation state, and generate draft output."""
        normalized = self.audio_adapter.normalize_stt_transcript(request.transcript)
        session = self.session_store.get_or_create(request.conversation_id)
        draft = await self.llm_adapter.generate_draft(
            transcript=normalized,
            session=session,
            auth_context=request.auth_context,
            agent_mode=request.agent_mode,
        )
        return SimulationContext(
            call_request=request,
            normalized_transcript=normalized,
            session_state=session,
            draft_output=draft,
        )
