"""Masking of secrets in what the AI reads and what is recorded about it.

Applied to every tool result before a model sees it, and to tool arguments
before they are stored, whichever model is used: credentials that a provider
answer happened to contain are never passed on.
"""

from __future__ import annotations

import re
from typing import Any

from omniosint.core.logging import REDACTED, redact

# Common credential formats. Deliberately specific: hashes, UUIDs and other
# identifiers an investigation needs must stay readable.
_PATTERNS = (
    re.compile(r"sk-ant-[A-Za-z0-9_\-]{16,}"),  # Anthropic
    re.compile(r"sk-[A-Za-z0-9]{32,}"),  # OpenAI-style
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),  # AWS access key id
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),  # GitHub
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),  # Slack
    re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),  # Google API key
    re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),  # JWT
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|token)\s*[:=]\s*\S+"),
)


def mask_text(text: str) -> str:
    for pattern in _PATTERNS:
        text = pattern.sub(REDACTED, text)
    return text


def mask(value: Any, *, _depth: int = 0) -> Any:
    """``value`` with sensitive keys and credential-like strings masked."""
    value = redact(value) if _depth == 0 else value
    if _depth > 8:
        return value
    if isinstance(value, str):
        return mask_text(value)
    if isinstance(value, dict):
        return {key: mask(item, _depth=_depth + 1) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [mask(item, _depth=_depth + 1) for item in value]
    return value
