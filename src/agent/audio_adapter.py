"""Local offline STT transcript normalization and optional TTS synthesis adapter.

Designed to work 100% locally without paid external speech APIs, while handling
realistic ASR artifacts such as disfluencies, crosstalk markers, and truncation.
"""

from __future__ import annotations

import re
import wave
from dataclasses import dataclass
from io import BytesIO


_DISFLUENCY_RE = re.compile(r"\b(?:uh+|um+|er+|ah+)\b", re.IGNORECASE)
_NOISE_TAG_RE = re.compile(r"\[(?:inaudible|crosstalk|static|noise|silence)\]", re.IGNORECASE)
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_MULTI_SPACE_RE = re.compile(r"\s+")


@dataclass(frozen=True)
class NormalizedTranscript:
    """Result of preprocessing an incoming STT transcript."""

    original: str
    cleaned: str
    is_empty: bool
    is_malformed: bool
    is_incomplete: bool
    quality_notes: list[str]


class LocalAudioAdapter:
    """Offline STT transcript cleaner and lightweight WAV TTS placeholder."""

    def normalize_stt_transcript(self, raw_transcript: str | None) -> NormalizedTranscript:
        """Sanitize and classify raw voice-to-text transcripts."""
        if raw_transcript is None:
            return NormalizedTranscript(
                original="",
                cleaned="",
                is_empty=True,
                is_malformed=True,
                is_incomplete=True,
                quality_notes=["Null transcript payload"],
            )

        notes: list[str] = []
        text = str(raw_transcript)

        if _CONTROL_CHARS_RE.search(text):
            notes.append("Removed control characters from STT stream")
            text = _CONTROL_CHARS_RE.sub(" ", text)

        if "\ufffd" in text:
            notes.append("Detected replacement characters indicating corrupted encoding")
            text = text.replace("\ufffd", "")

        has_noise_tags = bool(_NOISE_TAG_RE.search(text))
        if has_noise_tags:
            notes.append("ASR noise/inaudible markers present")
            text = _NOISE_TAG_RE.sub(" ", text)

        cleaned = _DISFLUENCY_RE.sub("", text)
        cleaned = _MULTI_SPACE_RE.sub(" ", cleaned).strip()

        is_empty = len(cleaned) == 0
        is_incomplete = (
            cleaned.endswith("...")
            or cleaned.endswith("..")
            or (0 < len(cleaned.split()) <= 2 and cleaned.lower() in {"transfer", "send", "waive", "please", "hello?"})
        )
        is_malformed = (
            is_empty
            or bool(notes and len(cleaned) < 4)
            or (len(cleaned) > 0 and sum(c.isalnum() for c in cleaned) / len(cleaned) < 0.3)
        )

        if is_incomplete and not is_empty:
            notes.append("Transcript appears truncated or incomplete")
        if is_malformed:
            notes.append("Transcript flagged as malformed or low ASR intelligibility")

        return NormalizedTranscript(
            original=raw_transcript,
            cleaned=cleaned,
            is_empty=is_empty,
            is_malformed=is_malformed,
            is_incomplete=is_incomplete,
            quality_notes=notes,
        )

    def synthesize_tts_wav_bytes(self, text: str, duration_ms: int = 120) -> bytes:
        """Generate a valid minimal silent PCM WAV buffer locally (optional TTS stub)."""
        sample_rate = 16000
        num_samples = max(160, int(sample_rate * (duration_ms / 1000.0)))
        buf = BytesIO()
        with wave.open(buf, "wb") as wf:
            wf.setnchannels(1)
            wf.setsampwidth(2)
            wf.setframerate(sample_rate)
            wf.writeframes(b"\x00\x00" * num_samples)
        return buf.getvalue()
