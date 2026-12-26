"""Structured logging with automatic secret redaction."""

from __future__ import annotations

import logging

from tracelens.security import RedactionPolicy


class RedactingFilter(logging.Filter):
    """Logging filter that scrubs sensitive patterns from log messages."""

    def __init__(self, policy: RedactionPolicy | None = None) -> None:
        super().__init__()
        self.policy = policy or RedactionPolicy()

    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        scrubbed = self.policy.redact_text(msg)
        if scrubbed != msg:
            record.msg = scrubbed
            record.args = ()
        return True


def configure_logging(
    level: int = logging.INFO,
    policy: RedactionPolicy | None = None,
) -> logging.Logger:
    """Configure and return the root ``tracelens`` logger."""
    logger = logging.getLogger("tracelens")
    logger.setLevel(level)
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)s [%(name)s] %(message)s")
        )
        handler.addFilter(RedactingFilter(policy))
        logger.addHandler(handler)
    return logger
