"""Structured JSON logger with automatic PII/credential redaction."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any

from src.config import get_settings
from src.utils.redaction import redact_sensitive_text


class _JSONPIIRedactingFormatter(logging.Formatter):
    """Formats log records as single-line JSON with optional PII redaction."""

    def __init__(self, redact: bool = True) -> None:
        super().__init__()
        self.redact = redact

    def format(self, record: logging.LogRecord) -> str:
        message = record.getMessage()
        if self.redact:
            message = redact_sensitive_text(message)

        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": message,
        }
        if hasattr(record, "extra_fields") and isinstance(record.extra_fields, dict):
            cleaned_extra: dict[str, Any] = {}
            for k, v in record.extra_fields.items():
                if isinstance(v, str) and self.redact:
                    cleaned_extra[k] = redact_sensitive_text(v)
                else:
                    cleaned_extra[k] = v
            payload["context"] = cleaned_extra

        if record.exc_info:
            exc_text = self.formatException(record.exc_info)
            payload["exception"] = redact_sensitive_text(exc_text) if self.redact else exc_text

        return json.dumps(payload, default=str)


def get_logger(name: str) -> logging.Logger:
    """Return a configured structured logger instance."""
    settings = get_settings()
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(_JSONPIIRedactingFormatter(redact=settings.enable_pii_log_redaction))
        logger.addHandler(handler)
        logger.setLevel(getattr(logging, settings.log_level.upper(), logging.INFO))
        logger.propagate = False
    return logger
