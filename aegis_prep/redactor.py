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
    # PEM private keys (full block or truncated BEGIN + base64 body lines, linear-time regex)
    _SecretPattern(
        "pem_private_key_block",
        re.compile(
            r"-----BEGIN(?: [A-Z0-9]+)* PRIVATE KEY-----(?:\r?\n(?![-]{5}END )[^\r\n]*)*\r?\n-----END(?: [A-Z0-9]+)* PRIVATE KEY-----"
        ),
        "replace_full",
    ),
    _SecretPattern(
        "pem_private_key_truncated",
        re.compile(
            r"-----BEGIN(?: [A-Z0-9]+)* PRIVATE KEY-----(?:\r?\n[ \t]*[A-Za-z0-9+/=_-]{16,}[ \t]*)+"
        ),
        "replace_full",
    ),
    _SecretPattern(
        "pem_private_key_header",
        re.compile(r"-----BEGIN(?: [A-Z0-9]+)* PRIVATE KEY-----"),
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
        "sendgrid_api_key",
        re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b"),
        "replace_full",
    ),
    _SecretPattern(
        "gitlab_pat",
        re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
        "replace_full",
    ),
    _SecretPattern(
        "npm_token",
        re.compile(r"\bnpm_[A-Za-z0-9]{30,}\b"),
        "replace_full",
    ),
    _SecretPattern(
        "google_oauth_client_secret",
        re.compile(r"\bGOCSPX-[A-Za-z0-9_-]{20,}\b"),
        "replace_full",
    ),
    _SecretPattern(
        "digitalocean_token",
        re.compile(r"\bdop_v1_[a-f0-9]{40,}\b"),
        "replace_full",
    ),
    _SecretPattern(
        "azure_storage_account_key",
        re.compile(r"(AccountKey=)([A-Za-z0-9+/=]{20,})"),
        "replace_group2",
    ),
    _SecretPattern(
        "jwt_literal",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "replace_full",
    ),
    # Connection strings with embedded credentials (supports +driver schemes, empty username, '/', and '@' in password)
    _SecretPattern(
        "connection_string_password",
        re.compile(
            r"((?:postgres(?:ql)?|mysql|mariadb|mongodb|redis|rediss|amqp|amqps|mssql|sqlserver|https?|ftp|smtps?)(?:\+[A-Za-z0-9_.-]+)?://[^:\s/'\"@]*:)([^\s'\"?#]+)(@([^:/@\s'\"?]+))"
        ),
        "replace_group2",
    ),
    # Bearer & Basic authorization tokens with literal values
    _SecretPattern(
        "bearer_token",
        re.compile(r"((?:Bearer|Basic)\s+)([A-Za-z0-9\-._~+/]{16,}=*)(?!\w)"),
        "replace_group2",
    ),
    # AWS SigV4 presigned URL credentials, session tokens & signatures
    _SecretPattern(
        "aws_presigned_query_secret",
        re.compile(r"(?i)((?:X-Amz-Security-Token|X-Amz-Signature|X-Amz-Credential)=)([^&\s'\"<>]{16,})"),
        "replace_group2",
    ),
    # Quoted secret assignments (plain keys, prefixed var names, hyphenated JSON keys like "x-api-key")
    _SecretPattern(
        "quoted_secret_assignment",
        re.compile(
            r"(?i)((?:(?<=^)|(?<=[\s,{(\[]))(?:['\"])?[A-Za-z0-9_-]{0,40}(?:api[-_]?key|secret[-_]?key|app[-_]?secret|aws_secret_access_key|"
            r"access[-_]?token|auth[-_]?token|refresh[-_]?token|private[-_]?key|client[-_]?secret|jwt[-_]?secret|"
            r"signing[-_]?key|encryption[-_]?key|db[-_]?password|database[-_]?password|master[-_]?password|"
            r"db[-_]?pass|db[-_]?pwd|passphrase|credentials|password|passwd|webhook[-_]?secret|bearer[-_]?token|"
            r"token|secret)(?:['\"])?\s*[:=]\s*)(['\"])([^'\"\n]{6,})(\2)"
        ),
        "replace_assignment",
    ),
    # Unquoted .env, INI (aws_secret_access_key = ...), YAML (password: value), and Dockerfile ENV/ARG assignments
    _SecretPattern(
        "env_secret_assignment",
        re.compile(
            r"(?m)^(\s*(?:(?:export|ENV|ARG)\s+)?(?:[A-Z0-9_]{0,40}(?:API_KEY|SECRET_KEY|SECRET|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_KEY|PASSWORD|PASSWD|DB_PASS|GITHUB_TOKEN|STRIPE_KEY|PASSPHRASE|DB_PWD|TOKEN)"
            r"|aws_secret_access_key|aws_session_token|password|passwd|passphrase|db_password|db_pass|db_pwd|client_secret|api_key|secret_key|app_secret)\s*[:=]\s*)"
            r"([^\s#'\"\[\]()]{6,})(?=\s*(?:#.*)?$)"
        ),
        "replace_group2",
    ),
)

_HIGH_CONFIDENCE_PATTERNS: frozenset[str] = frozenset(
    {p.name for p in _PATTERNS if p.mode == "replace_full"} | {"azure_storage_account_key"}
)

# Safe placeholder values that should not be flagged as hardcoded real secrets
_SAFE_PLACEHOLDER_PREFIXES = (
    "your_",
    "your-",
    "your ",
    "<your",
    "changeme",
    "replace_me",
    "example",
    "placeholder",
    "fake-",
    "fake_",
    "dummy",
    "test-key",
    "test_key",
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


_PLACEHOLDER_CONN_HOSTS = frozenset({"localhost", "127.0.0.1", "example.com", "example.org", "example.net", "host"})
_PLACEHOLDER_CONN_PASSWORDS = frozenset({"password", "pass", "passwd", "secret", "token", "changeme", "example", "your_password"})


def _is_placeholder_connection_match(m: re.Match[str]) -> bool:
    """Ignore documentation/local placeholder DB URLs like user:password@ or *@localhost / example.com."""
    pw = m.group(2).strip().lower()
    if pw in _PLACEHOLDER_CONN_PASSWORDS:
        return True
    # Avoid matching `https://example.com:8443/path/user@host` as user:pass@host
    prefix = m.group(1)
    user_part = prefix.split("://", 1)[1].rstrip(":") if "://" in prefix else ""
    if "." in user_part and re.match(r"^\d+/", pw):
        return True
    host = (m.group(4) or "").strip().lower() if len(m.groups()) >= 4 else ""
    if host in _PLACEHOLDER_CONN_HOSTS or host.endswith(".example.com"):
        return True
    return False


_ENV_TEMPLATE_RE = re.compile(r"^(?:\$\{[A-Za-z0-9_.:-]+\}|\$[A-Za-z_][A-Za-z0-9_]*|\{\{[^}]+\}\})$")
_PURE_NUMERIC_RE = re.compile(r"^-?\d+(?:\.\d+)?$")
_TYPE_ANNOTATION_RE = re.compile(r"^[A-Za-z_][\w.]*\[[^\n]+\]$")


def _is_placeholder(value: str, *, pattern_name: str = "") -> bool:
    stripped = value.strip()
    low = stripped.lower()
    if low.startswith(REDACTED_TOKEN.lower()):
        # B-9: If >= 8 chars of unredacted payload remain after ****REDACTED**** (e.g. JSON PEM body), do NOT skip.
        return len(stripped) - len(REDACTED_TOKEN) < 8
    if _ENV_TEMPLATE_RE.match(stripped):
        return True
    if any(low.startswith(prefix.lower()) for prefix in _SAFE_PLACEHOLDER_PREFIXES):
        return True
    if pattern_name == "quoted_secret_assignment" and _TYPE_ANNOTATION_RE.match(stripped):
        return True
    if pattern_name == "env_secret_assignment":
        if stripped.endswith((",", ")", ":")) or "(" in stripped or _PURE_NUMERIC_RE.match(stripped):
            return True
        if low in (
            "none",
            "true",
            "false",
            "null",
            "undefined",
            "password",
            "secret",
            "api_key",
            "string",
            "number",
            "boolean",
            "object",
            "optional",
            "str",
            "int",
            "bytes",
        ):
            return True
    return False


# Layer 2 (D13 / B-9): broad redaction-only patterns used ONLY to mask code snippet lines (never emit risk facts).
# Includes private[-_]?key and limits auth matching so `author` / `authority` are never masked.
_BROAD_SNIPPET_KEY_CORE = (
    r"(?:secret|token|passw[a-z]{0,12}|pwd|passphrase|credential[s]?|api[-_]?key|private[-_]?key|"
    r"authorization|auth[-_]?token|(?:(?<=^)|(?<=[\s'\"_.-]))auth(?=$|[\s'\"_.:=-]))"
)
_BROAD_SNIPPET_QUOTED_RE = re.compile(
    rf"(?i)((?:(?<=^)|(?<=[\s,{{(\[]))(?:['\"])?[A-Za-z0-9_.-]{{0,40}}{_BROAD_SNIPPET_KEY_CORE}[A-Za-z0-9_.-]{{0,30}}(?:['\"])?\s*[:=]\s*)"
    r"(['\"])([^'\"\n]+)(\2)"
)
_BROAD_SNIPPET_UNQUOTED_RE = re.compile(
    rf"(?im)^(\s*(?:export\s+)?[A-Za-z0-9_.-]{{0,40}}{_BROAD_SNIPPET_KEY_CORE}[A-Za-z0-9_.-]{{0,30}}\s*[:=]\s*)"
    r"([^\s#'\"][^\n#]*?)(?=\s*(?:#.*)?$)"
)


def redact_snippet_line(line: str) -> tuple[str, int]:
    """Two-layer snippet redaction (D13): applies Layer 1 detection patterns, then broad redaction-only patterns.

    Broad Layer 2 patterns mask any value assigned to a secret-like key name regardless of value shape,
    without emitting hardcoded-secret risk facts.
    """
    result, total = redact_text(line)
    if not result:
        return result, total

    def _sub_broad_quoted(m: re.Match[str]) -> str:
        nonlocal total
        val = m.group(3)
        if _is_placeholder(val, pattern_name="quoted_secret_assignment"):
            return m.group(0)
        total += 1
        return f"{m.group(1)}{m.group(2)}{REDACTED_TOKEN}{m.group(4)}"

    result = _BROAD_SNIPPET_QUOTED_RE.sub(_sub_broad_quoted, result)

    def _sub_broad_unquoted(m: re.Match[str]) -> str:
        nonlocal total
        val = m.group(2).strip()
        if _is_placeholder(val, pattern_name="env_secret_assignment"):
            return m.group(0)
        # Do not clobber obvious code expressions (function calls, dotted attribute lookups, brackets)
        if any(ch in val for ch in ("(", ")", "[", "]")) or re.match(r"^[a-z_][a-z0-9_]*\.[A-Za-z_]", val):
            return m.group(0)
        total += 1
        return f"{m.group(1)}{REDACTED_TOKEN}"

    result = _BROAD_SNIPPET_UNQUOTED_RE.sub(_sub_broad_unquoted, result)
    return result, total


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
                if pname == "connection_string_password" and _is_placeholder_connection_match(m):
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
    return list(dict.fromkeys(name for name, _ in extract_secret_matches(text)))


def detect_high_confidence_secret_matches(text: str) -> list[str]:
    """Return names of high-confidence provider key / PEM / JWT patterns matched in `text`."""
    return list(dict.fromkeys(name for name, _ in extract_secret_matches(text, high_confidence_only=True)))


def extract_secret_matches(
    text: str,
    *,
    high_confidence_only: bool = False,
    allow_unquoted_env: bool = True,
) -> list[tuple[str, str]]:
    """Return `(pattern_name, matched_secret_value)` pairs for direct deterministic redaction."""
    # Pre-locate presigned query value spans so ASIA... inside X-Amz-Credential= is classified as presigned_url_signature
    presigned_spans: list[tuple[int, int]] = []
    for pat in _PATTERNS:
        if pat.name == "aws_presigned_query_secret":
            for pm in pat.regex.finditer(text):
                presigned_spans.append((pm.start(2), pm.end(2)))

    def _inside_presigned(start: int, end: int) -> bool:
        return any(ps <= start and end <= pe for ps, pe in presigned_spans)

    matches: list[tuple[str, str]] = []
    for pattern in _PATTERNS:
        if not allow_unquoted_env and pattern.name == "env_secret_assignment":
            continue
        if high_confidence_only and pattern.name not in _HIGH_CONFIDENCE_PATTERNS and pattern.name != "aws_presigned_query_secret":
            continue
        for m in pattern.regex.finditer(text):
            if pattern.mode == "replace_full":
                val = m.group(0)
                if val == REDACTED_TOKEN:
                    continue
                if pattern.name == "aws_access_key_id" and _inside_presigned(m.start(0), m.end(0)):
                    continue
                matches.append((pattern.name, val))
            elif pattern.mode == "replace_group2":
                val = m.group(2)
                if _is_placeholder(val, pattern_name=pattern.name):
                    continue
                if pattern.name == "connection_string_password" and _is_placeholder_connection_match(m):
                    continue
                matches.append((pattern.name, val))
            elif pattern.mode == "replace_assignment":
                val = m.group(3)
                if _is_placeholder(val, pattern_name=pattern.name):
                    continue
                matches.append((pattern.name, val))
    return matches
