import re

_REDACT_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # Private key blocks
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.MULTILINE,
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    # AWS access keys
    (re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA)[A-Z0-9]{16}\b"), "[REDACTED]"),
    # GitHub tokens
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b"), "[REDACTED]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[REDACTED]"),
    # Google / Gemini API keys
    (re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), "[REDACTED]"),
    # OpenAI / Anthropic style keys
    (re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{20,}\b"), "[REDACTED]"),
    # Database / URI credentials: scheme://user:password@host
    (
        re.compile(r"([a-zA-Z][a-zA-Z0-9+.\-]*://[^:\s/@]+:)([^@\s]+)(@)"),
        r"\1[REDACTED]\3",
    ),
    # Bearer / Basic authorization tokens
    (re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*"), r"\1 [REDACTED]"),
    # Generic assignment: password/secret/token/api_key = "..."
    (
        re.compile(
            r"(?i)(\b(?:password|passwd|pwd|secret|api_key|apikey|token|access_key)\b\s*[:=]\s*['\"]?)([^'\"\s,;]{6,})(['\"]?)"
        ),
        r"\1[REDACTED]\3",
    ),
]


def redact_secrets(text: str) -> str:
    """Redact credentials, tokens, private keys, and URL passwords from arbitrary text."""
    if not text:
        return ""
    sanitized = text
    for pattern, replacement in _REDACT_PATTERNS:
        sanitized = pattern.sub(replacement, sanitized)
    return sanitized
