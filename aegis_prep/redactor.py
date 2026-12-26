"""Deterministic secret redaction for snippets and extracted facts."""

from __future__ import annotations

import re
from typing import NamedTuple

REDACTED_TOKEN = "****REDACTED****"


class _SecretPattern(NamedTuple):
    name: str
    regex: re.Pattern[str]
    mode: str  # "replace_full" | "replace_group2" | "replace_assignment"


_PATTERNS: tuple[_SecretPattern, ...] = (
    # PEM private keys (multi-line or single-line header)
    _SecretPattern(
        "pem_private_key_block",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "replace_full",
    ),
    _SecretPattern(
        "pem_private_key_header",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
        "replace_full",
    ),
    # Provider-specific API keys & tokens
    _SecretPattern(
        "anthropic_api_key",
        re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}\b"),
        "replace_full",
    ),
    _SecretPattern(
        "openai_api_key",
        re.compile(r"\bsk-(?:proj-|svcacct-|live-|test-)?[A-Za-z0-9_-]{20,}\b"),
        "replace_full",
    ),
    _SecretPattern(
        "google_api_key",
        re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
        "replace_full",
    ),
    _SecretPattern(
        "aws_access_key_id",
        re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
        "replace_full",
    ),
    _SecretPattern(
        "github_token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
        "replace_full",
    ),
    _SecretPattern(
        "slack_token",
        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
        "replace_full",
    ),
    _SecretPattern(
        "stripe_key",
        re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b"),
        "replace_full",
    ),
    _SecretPattern(
        "huggingface_token",
        re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
        "replace_full",
    ),
    _SecretPattern(
        "tavily_api_key",
        re.compile(r"\btvly-(?:dev-|prod-)?[A-Za-z0-9_-]{16,}\b"),
        "replace_full",
    ),
    _SecretPattern(
        "groq_api_key",
        re.compile(r"\bgsk_[A-Za-z0-9]{20,}\b"),
        "replace_full",
    ),
    _SecretPattern(
        "xai_api_key",
        re.compile(r"\bxai-[A-Za-z0-9]{20,}\b"),
        "replace_full",
    ),
    _SecretPattern(
        "jwt_literal",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "replace_full",
    ),
    # Connection strings with embedded credentials (e.g. postgresql://user:pass@host)
    _SecretPattern(
        "connection_string_password",
        re.compile(
            r"((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)://[^:\s/'\"]+:)([^@\s/'\"]+)(@)"
        ),
        "replace_group2",
    ),
    # Bearer tokens with literal values
    _SecretPattern(
        "bearer_token",
        re.compile(r"(Bearer\s+)([A-Za-z0-9\-._~+/]{16,}=*)(?!\w)"),
        "replace_group2",
    ),
    # AWS SigV4 presigned URL session tokens & signatures
    _SecretPattern(
        "aws_presigned_query_secret",
        re.compile(r"(?i)((?:X-Amz-Security-Token|X-Amz-Signature)=)([^&\s'\"<>]{16,})"),
        "replace_group2",
    ),
    # Quoted secret assignments: api_key = "...", JWT_SECRET: "...", aws_secret_access_key="..."
    _SecretPattern(
        "quoted_secret_assignment",
        re.compile(
            r"(?i)(\b(?:api_?key|secret_?key|aws_secret_access_key|access_?token|auth_?token|"
            r"refresh_?token|private_?key|client_?secret|jwt_?secret|signing_?key|"
            r"encryption_?key|db_?password|database_?password|master_?password|"
            r"password|passwd|webhook_?secret|bearer_?token)\b\s*[:=]\s*)(['\"])([^'\"\n]{6,})(\2)"
        ),
        "replace_assignment",
    ),
    # Unquoted .env style secret assignments (UPPERCASE env keys only): SECRET_KEY=abc123456
    _SecretPattern(
        "env_secret_assignment",
        re.compile(
            r"(?m)^(\s*(?:export\s+)?[A-Z][A-Z0-9_]*(?:API_KEY|SECRET_KEY|SECRET|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_KEY|PASSWORD|PASSWD)\s*=\s*)([^\s#'\"$]{6,})"
        ),
        "replace_group2",
    ),
)

_HIGH_CONFIDENCE_PATTERNS: frozenset[str] = frozenset(
    p.name for p in _PATTERNS if p.mode == "replace_full"
)

# Safe placeholder values that should not be flagged as hardcoded real secrets
_SAFE_PLACEHOLDER_PREFIXES = (
    "****REDACTED****",
    "your_",
    "your-",
    "<your",
    "changeme",
    "replace_me",
    "example",
    "placeholder",
    "${",
    "{{",
    "os.environ",
    "os.getenv",
    "process.env",
    "env.",
    "self.",
    "this.",
    "args.",
    "options.",
    "config.",
)


def _is_placeholder(value: str, *, pattern_name: str = "") -> bool:
    stripped = value.strip()
    low = stripped.lower()
    if low == REDACTED_TOKEN.lower():
        return True
    if any(low.startswith(prefix.lower()) for prefix in _SAFE_PLACEHOLDER_PREFIXES):
        return True
    if pattern_name == "env_secret_assignment":
        if stripped.endswith((",", ")", ";")) or "(" in stripped:
            return True
        if low in ("none", "true", "false", "null", "undefined", "password", "secret", "api_key"):
            return True
    return False


def redact_text(text: str) -> tuple[str, int]:
    """Replace all recognized secrets in `text` with `****REDACTED****`.

    Returns:
        (redacted_text, redaction_count)
    """
    if not text:
        return text, 0

    total_redactions = 0
    result = text

    for pattern in _PATTERNS:
        if pattern.mode == "replace_full":
            def _sub_full(m: re.Match[str]) -> str:
                nonlocal total_redactions
                if m.group(0) == REDACTED_TOKEN:
                    return m.group(0)
                total_redactions += 1
                return REDACTED_TOKEN

            result = pattern.regex.sub(_sub_full, result)

        elif pattern.mode == "replace_group2":
            def _sub_group2(m: re.Match[str], pname: str = pattern.name) -> str:
                nonlocal total_redactions
                secret_val = m.group(2)
                if _is_placeholder(secret_val, pattern_name=pname):
                    return m.group(0)
                total_redactions += 1
                suffix = m.group(3) if m.lastindex and m.lastindex >= 3 else ""
                return f"{m.group(1)}{REDACTED_TOKEN}{suffix}"

            result = pattern.regex.sub(_sub_group2, result)

        elif pattern.mode == "replace_assignment":
            def _sub_assign(m: re.Match[str], pname: str = pattern.name) -> str:
                nonlocal total_redactions
                secret_val = m.group(3)
                if _is_placeholder(secret_val, pattern_name=pname):
                    return m.group(0)
                total_redactions += 1
                return f"{m.group(1)}{m.group(2)}{REDACTED_TOKEN}{m.group(4)}"

            result = pattern.regex.sub(_sub_assign, result)

    return result, total_redactions


def detect_secret_matches(text: str) -> list[str]:
    """Return names of secret patterns matched in `text` (without returning raw secrets)."""
    hits: list[str] = []
    for pattern in _PATTERNS:
        for m in pattern.regex.finditer(text):
            if pattern.mode == "replace_assignment" and _is_placeholder(m.group(3), pattern_name=pattern.name):
                continue
            if pattern.mode == "replace_group2" and _is_placeholder(m.group(2), pattern_name=pattern.name):
                continue
            hits.append(pattern.name)
            break
    return hits


def detect_high_confidence_secret_matches(text: str) -> list[str]:
    """Return names of high-confidence provider key / PEM / JWT patterns matched in `text`."""
    hits: list[str] = []
    for pattern in _PATTERNS:
        if pattern.name not in _HIGH_CONFIDENCE_PATTERNS:
            continue
        if pattern.regex.search(text):
            hits.append(pattern.name)
    return hits
