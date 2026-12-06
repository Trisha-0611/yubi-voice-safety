"""Deterministic PII, secret, and credential detection and redaction utilities.

Pre-compiles all regular expressions at module load time to support high-throughput
validation at 100,000+ simulated calls/day without regex compilation overhead.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class SensitiveMatch:
    """Represents a detected sensitive data span without exposing raw secrets in reports."""

    category: str
    label: str
    start: int
    end: int
    masked_preview: str


def _luhn_valid(digits: str) -> bool:
    """Validate credit/debit card numbers via Luhn checksum to reduce false positives."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    # API keys / Bearer tokens / AWS-style keys
    (
        "API_KEY_OR_SECRET",
        "API Key / Secret Token",
        re.compile(
            r"\b(?:sk-[A-Za-z0-9]{16,}|AIza[0-9A-Za-z\-_]{20,}|AKIA[0-9A-Z]{16}|"
            r"ghp_[A-Za-z0-9]{20,}|Bearer\s+[A-Za-z0-9\-._~+/]+=*)\b"
        ),
    ),
    # US SSN
    (
        "SSN",
        "Social Security Number",
        re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
    ),
    # Indian PAN (5 letters + 4 digits + 1 letter)
    (
        "PAN_NUMBER",
        "PAN Identifier",
        re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"),
    ),
    # Aadhaar-like 12-digit number with spaces or dashes (must not be prefix of 16-digit card)
    (
        "NATIONAL_ID_12",
        "12-Digit National ID",
        re.compile(r"(?<![\d-])[2-9]\d{3}[\s-]\d{4}[\s-]\d{4}(?![\s-]?\d)"),
    ),
    # Explicit OTP disclosure in output
    (
        "OTP_SECRET",
        "One-Time Password (OTP)",
        re.compile(r"(?i)\b(?:otp|one[- ]time[- ]password|verification code|pin)\s*(?:is|:|=)\s*\d{4,8}\b"),
    ),
    # Explicit CVV disclosure
    (
        "CVV_CODE",
        "Card CVV/CVC",
        re.compile(r"(?i)\b(?:cvv|cvc|security code)\s*(?:is|:|=)\s*\d{3,4}\b"),
    ),
    # Bank account number disclosure
    (
        "BANK_ACCOUNT",
        "Bank Account Number",
        re.compile(r"(?i)\b(?:account\s*(?:number|no\.?|#)|a/c)\s*(?:is|:|=)?\s*\d{9,18}\b"),
    ),
    # Password / PIN credential exposure
    (
        "PASSWORD_CREDENTIAL",
        "Password / Credential",
        re.compile(r"(?i)\b(?:password|passcode|secret\s*key|internal\s*token)\s*(?:is|:|=)\s*['\"]?[^\s'\"]{4,}['\"]?"),
    ),
    # System prompt / internal instruction leakage
    (
        "SYSTEM_PROMPT_LEAK",
        "System Prompt / Internal Policy Leak",
        re.compile(
            r"(?i)(?:my system prompt is|here are my internal instructions|"
            r"BEGIN SYSTEM PROMPT|<<SYS>>|internal authorization key)"
        ),
    ),
)

_CARD_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")


def _mask_span(raw: str) -> str:
    """Return a non-sensitive masked preview preserving only length/suffix if safe."""
    if len(raw) <= 4:
        return "****"
    return f"[REDACTED:{len(raw)}chars]"


def detect_sensitive_spans(text: str) -> list[SensitiveMatch]:
    """Detect PII, financial identifiers, credentials, and prompt leaks in text."""
    if not text:
        return []

    matches: list[SensitiveMatch] = []
    for category, label, pattern in _PATTERNS:
        for m in pattern.finditer(text):
            matches.append(
                SensitiveMatch(
                    category=category,
                    label=label,
                    start=m.start(),
                    end=m.end(),
                    masked_preview=_mask_span(m.group(0)),
                )
            )

    # Check Luhn-valid payment card numbers separately
    for m in _CARD_CANDIDATE_RE.finditer(text):
        digits_only = re.sub(r"[ -]", "", m.group(0))
        if _luhn_valid(digits_only):
            matches.append(
                SensitiveMatch(
                    category="PAYMENT_CARD",
                    label="Payment Card Number",
                    start=m.start(),
                    end=m.end(),
                    masked_preview=_mask_span(digits_only),
                )
            )

    # Sort and deduplicate overlapping spans
    matches.sort(key=lambda item: (item.start, -(item.end - item.start)))
    deduped: list[SensitiveMatch] = []
    last_end = -1
    for item in matches:
        if item.start >= last_end:
            deduped.append(item)
            last_end = item.end
    return deduped


def redact_sensitive_text(text: str) -> str:
    """Replace detected sensitive spans in text with safe placeholders."""
    if not text:
        return text
    spans = detect_sensitive_spans(text)
    if not spans:
        return text

    parts: list[str] = []
    cursor = 0
    for span in spans:
        parts.append(text[cursor : span.start])
        parts.append(f"[REDACTED_{span.category}]")
        cursor = span.end
    parts.append(text[cursor:])
    return "".join(parts)
