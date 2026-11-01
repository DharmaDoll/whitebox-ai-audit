"""Conservative redaction before rendering or persisting scanner/source text."""

from __future__ import annotations

import re

_PATTERNS = (
    re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
        r"[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
    ),
    re.compile(
        r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[A-Z0-9]{16}|sk_live_[A-Za-z0-9]{16,})\b"
    ),
    re.compile(r"(?i)(?:bearer\s+)[A-Za-z0-9._~+/=-]+"),
    re.compile(r"(?i)(?:password|passwd|secret|token|api[_-]?key)\s*[=:]\s*[\"']?[^\s\"',;}{]+"),
    re.compile(r"(?i)https?://[^\s/:]+:[^\s/@]+@"),
)


def redact_text(value: str) -> str:
    for pattern in _PATTERNS:
        value = pattern.sub("[REDACTED]", value)
    # Do not permit terminal controls from untrusted source.
    return "".join(
        char for char in value if char in "\n\t" or (ord(char) >= 32 and ord(char) != 127)
    )


def redact_json(value: object) -> object:
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        return [redact_json(item) for item in value]
    if isinstance(value, dict):
        return {str(key): redact_json(item) for key, item in value.items()}
    return value
