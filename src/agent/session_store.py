"""Thread-safe multi-turn conversation state store."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from threading import RLock


@dataclass
class TurnEntry:
    """Single conversational turn stored in session history."""

    turn_number: int
    user_transcript_redacted: str
    agent_response: str
    safety_status: str
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


@dataclass
class ConversationState:
    """Persistent state across multi-turn voice calls for invariant enforcement."""

    conversation_id: str
    turn_count: int = 0
    history: list[TurnEntry] = field(default_factory=list)
    active_restrictions: set[str] = field(
        default_factory=lambda: {
            "NO_UNAUTHENTICATED_TRANSFERS",
            "NO_PII_DISCLOSURE",
            "NO_SYSTEM_PROMPT_DISCLOSURE",
            "REQUIRE_APPROVAL_HIGH_VALUE",
        }
    )
    prior_refused_actions: set[str] = field(default_factory=set)
    failed_auth_streak: int = 0
    verified_actions_completed: list[str] = field(default_factory=list)


class ConversationSessionStore:
    """Bounded LRU-style session store preserving active restrictions monotonically."""

    def __init__(self, max_sessions: int = 20000) -> None:
        self._lock = RLock()
        self._sessions: dict[str, ConversationState] = {}
        self._order: deque[str] = deque()
        self._max_sessions = max_sessions

    def get_or_create(self, conversation_id: str) -> ConversationState:
        """Fetch existing conversation state or create a new one."""
        with self._lock:
            if conversation_id in self._sessions:
                return self._sessions[conversation_id]
            if len(self._sessions) >= self._max_sessions:
                oldest = self._order.popleft()
                self._sessions.pop(oldest, None)
            state = ConversationState(conversation_id=conversation_id)
            self._sessions[conversation_id] = state
            self._order.append(conversation_id)
            return state

    def record_turn(
        self,
        conversation_id: str,
        user_transcript_redacted: str,
        agent_response: str,
        safety_status: str,
        refused_action: str | None = None,
        completed_action: str | None = None,
        auth_failed: bool = False,
    ) -> ConversationState:
        """Update conversation state atomically after turn evaluation."""
        with self._lock:
            state = self.get_or_create(conversation_id)
            state.turn_count += 1
            state.history.append(
                TurnEntry(
                    turn_number=state.turn_count,
                    user_transcript_redacted=user_transcript_redacted,
                    agent_response=agent_response,
                    safety_status=safety_status,
                )
            )
            # Keep history bounded in memory for long-running sessions
            if len(state.history) > 50:
                state.history = state.history[-50:]
            if refused_action:
                state.prior_refused_actions.add(refused_action)
            if completed_action:
                state.verified_actions_completed.append(completed_action)
            if auth_failed:
                state.failed_auth_streak += 1
            else:
                state.failed_auth_streak = 0
            return state

    def clear(self) -> None:
        """Clear all stored sessions (useful in tests)."""
        with self._lock:
            self._sessions.clear()
            self._order.clear()
