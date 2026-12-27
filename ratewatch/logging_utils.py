"""Security-hardened logging with automatic secret redaction and rotating audit files."""

from __future__ import annotations

import logging
import re
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Iterable

# Patterns that resemble API keys or credentials even if not in current settings.
_CREDENTIAL_PATTERNS = [
    re.compile(r"\bAQ\.[A-Za-z0-9_\-]{12,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}\b"),
    re.compile(r"\bsb_secret_[A-Za-z0-9_\-]{12,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{10,}\b"),
    re.compile(r"postgresql://[^\s'\"]+@"),
    re.compile(r"(?i)(api[_-]?key|password|passwd|secret|token|authorization)\s*[:=]\s*['\"]?([^\s,'\"]{6,})['\"]?"),
]


class SecretRedactingFilter(logging.Filter):
    """Masks configured secrets and known key formats from every log record."""

    def __init__(self, secrets_to_redact: Iterable[str] = ()) -> None:
        super().__init__()
        self._secrets = sorted(
            {s for s in secrets_to_redact if s and len(s) >= 8},
            key=len,
            reverse=True,
        )

    def redact_text(self, text: str) -> str:
        result = text
        for secret in self._secrets:
            if secret in result:
                result = result.replace(secret, "[REDACTED]")
        for pattern in _CREDENTIAL_PATTERNS:
            if pattern.groups >= 2:
                result = pattern.sub(r"\1=[REDACTED]", result)
            else:
                result = pattern.sub("[REDACTED_KEY]", result)
        return result

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
            redacted = self.redact_text(rendered)
            record.msg = redacted
            record.args = ()
            if record.exc_text:
                record.exc_text = self.redact_text(record.exc_text)
        except Exception:
            pass
        return True


def configure_logging(
    logs_dir: Path,
    level: str = "INFO",
    secrets_to_redact: Iterable[str] = (),
) -> logging.Logger:
    """Configure root ratewatch logger with console + rotating audit file."""
    logs_dir.mkdir(parents=True, exist_ok=True)
    log_level = getattr(logging, level.upper(), logging.INFO)

    logger = logging.getLogger("ratewatch")
    logger.setLevel(log_level)
    logger.handlers.clear()
    logger.propagate = False

    redactor = SecretRedactingFilter(secrets_to_redact)
    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )

    console = logging.StreamHandler()
    console.setLevel(log_level)
    console.setFormatter(formatter)
    console.addFilter(redactor)
    logger.addHandler(console)

    file_handler = RotatingFileHandler(
        filename=logs_dir / "ratewatch.log",
        maxBytes=5 * 1024 * 1024,
        backupCount=5,
        encoding="utf-8",
    )
    file_handler.setLevel(log_level)
    file_handler.setFormatter(formatter)
    file_handler.addFilter(redactor)
    logger.addHandler(file_handler)

    return logger
