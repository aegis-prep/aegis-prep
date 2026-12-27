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
    # PEM / PGP private keys (full block or truncated BEGIN + base64 body lines, linear-time regex)
    _SecretPattern(
        "pem_private_key_block",
        re.compile(
            r"-----BEGIN(?: [A-Z0-9]+)* PRIVATE KEY(?: BLOCK)?-----(?:\r?\n(?![-]{5}END )[^\r\n]*)*\r?\n-----END(?: [A-Z0-9]+)* PRIVATE KEY(?: BLOCK)?-----"
        ),
        "replace_full",
    ),
    _SecretPattern(
        "pem_private_key_truncated",
        re.compile(
            r"-----BEGIN(?: [A-Z0-9]+)* PRIVATE KEY(?: BLOCK)?-----(?:\r?\n[ \t]*[A-Za-z0-9+/=_-]{16,}[ \t]*)+"
        ),
        "replace_full",
    ),
    _SecretPattern(
        "pem_private_key_header",
        re.compile(r"-----BEGIN(?: [A-Z0-9]+)* PRIVATE KEY(?: BLOCK)?-----"),
        "replace_full",
    ),
    # Provider-specific API keys & tokens (linear-time regexes; body/left-attachment validated in Python; R7-22, R7-28)
    _SecretPattern(
        "anthropic_api_key",
        re.compile(r"sk-ant-[A-Za-z0-9_-]{16,}"),
        "replace_full",
    ),
    _SecretPattern(
        "openai_api_key",
        re.compile(r"sk-(?:proj-|svcacct-|live-|test-|or-v1-|admin-|None-|lf-)?[A-Za-z0-9_-]{20,}"),
        "replace_full",
    ),
    _SecretPattern(
        "google_api_key",
        re.compile(r"AIza[0-9A-Za-z_-]{30,}"),
        "replace_full",
    ),
    _SecretPattern(
        "aws_access_key_id",
        re.compile(r"(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}(?![0-9A-Z])"),
        "replace_full",
    ),
    _SecretPattern(
        "github_token",
        re.compile(r"(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})"),
        "replace_full",
    ),
    _SecretPattern(
        "slack_token",
        re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"),
        "replace_full",
    ),
    _SecretPattern(
        "slack_webhook_url",
        re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{16,}"),
        "replace_full",
    ),
    _SecretPattern(
        "stripe_key",
        re.compile(r"(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}"),
        "replace_full",
    ),
    _SecretPattern(
        "huggingface_token",
        re.compile(r"hf_[A-Za-z0-9]{20,}"),
        "replace_full",
    ),
    _SecretPattern(
        "tavily_api_key",
        re.compile(r"tvly-(?:dev-|prod-)?[A-Za-z0-9_-]{16,}"),
        "replace_full",
    ),
    _SecretPattern(
        "groq_api_key",
        re.compile(r"gsk_[A-Za-z0-9]{20,}"),
        "replace_full",
    ),
    _SecretPattern(
        "xai_api_key",
        re.compile(r"xai-[A-Za-z0-9]{20,}"),
        "replace_full",
    ),
    _SecretPattern(
        "sendgrid_api_key",
        re.compile(r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"),
        "replace_full",
    ),
    _SecretPattern(
        "gitlab_pat",
        re.compile(r"glpat-[A-Za-z0-9_-]{20,}"),
        "replace_full",
    ),
    _SecretPattern(
        "npm_token",
        re.compile(r"npm_[A-Za-z0-9]{30,}"),
        "replace_full",
    ),
    _SecretPattern(
        "google_oauth_client_secret",
        re.compile(r"GOCSPX-[A-Za-z0-9_-]{20,}"),
        "replace_full",
    ),
    _SecretPattern(
        "digitalocean_token",
        re.compile(r"dop_v1_[a-f0-9]{40,}"),
        "replace_full",
    ),
    _SecretPattern(
        "azure_storage_account_key",
        re.compile(r"(AccountKey=)([A-Za-z0-9+/=]{20,})"),
        "replace_group2",
    ),
    _SecretPattern(
        "jwt_literal",
        re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
        "replace_full",
    ),
    # Bearer & Basic authorization tokens with literal values (R6-38: require non-prose token shape for Basic)
    _SecretPattern(
        "bearer_token",
        re.compile(
            r"(Bearer\s+)([A-Za-z0-9\-._~+/]{16,}=*)(?!\w)|"
            r"(Basic\s+)((?=[A-Za-z0-9+/=]*[0-9A-Z])[A-Za-z0-9+/]{16,}={0,2})(?![A-Za-z0-9_/-])"
        ),
        "replace_group2",
    ),
    # AWS SigV4 presigned URL credentials, session tokens & signatures
    _SecretPattern(
        "aws_presigned_query_secret",
        re.compile(r"(?i)((?:X-Amz-Security-Token|X-Amz-Signature|X-Amz-Credential)=)([^&\s'\"<>]{16,})"),
        "replace_group2",
    ),
    # Quoted secret assignments: plain, typed, attribute, subscript, f/r/b-prefixed, triple-quoted, backtick (R5-17, R6-35, R6-40, R7-27, R10-24, R11-14)
    _SecretPattern(
        "quoted_secret_assignment",
        re.compile(
            r"(?i)((?:(?<=^)|(?<=[\s,{(\[]))(?:(?:[A-Za-z0-9_$]+\.){0,4}|[A-Za-z0-9_$.]+\[[ \t]{0,8})(?:['\"])?[A-Za-z0-9_-]{0,40}(?:api[-_]?key|access[-_]?key|secret[-_]?key(?:[-_]base)?|app[-_]?secret|aws_secret_access_key|"
            r"access[-_]?token|auth[-_]?token|refresh[-_]?token|private[-_]?key|client[-_]?secret|jwt[-_]?secret|"
            r"signing[-_]?key|encryption[-_]?key|db[-_]?password|database[-_]?password|master[-_]?password|"
            r"(?:(?<![A-Za-z0-9])pass(?:word|wd)?|(?<=[a-z])(?-i:Pass(?:word|wd)?))|(?:(?<![A-Za-z0-9])pwd|(?<=[a-z])(?-i:Pwd))|passphrase|credentials|webhook[-_]?secret|bearer[-_]?token|"
            r"serper[-_]?key|fernet[-_]?key|token|secret)(?:[-_][A-Za-z0-9_-]{1,24}|(?-i:(?<=[a-z0-9])[A-Z][A-Za-z0-9]{0,24})|\d{1,4})?(?:['\"])?(?:[ \t]{0,8}\])?(?:[ \t]{0,8}:[ \t]{0,8}(?:Final\[str\]|Optional\[str\]|str[ \t]*\|[ \t]*None|str|string|bytes))?[ \t]{0,32}[:=][ \t]{0,32}[fFrRbBuU]{0,2})(\"{1,3})((?:[^\"\\\n]|\\[^\n]){6,})(\2)"
        ),
        "replace_assignment",
    ),
    _SecretPattern(
        "quoted_secret_assignment",
        re.compile(
            r"(?i)((?:(?<=^)|(?<=[\s,{(\[]))(?:(?:[A-Za-z0-9_$]+\.){0,4}|[A-Za-z0-9_$.]+\[[ \t]{0,8})(?:['\"])?[A-Za-z0-9_-]{0,40}(?:api[-_]?key|access[-_]?key|secret[-_]?key(?:[-_]base)?|app[-_]?secret|aws_secret_access_key|"
            r"access[-_]?token|auth[-_]?token|refresh[-_]?token|private[-_]?key|client[-_]?secret|jwt[-_]?secret|"
            r"signing[-_]?key|encryption[-_]?key|db[-_]?password|database[-_]?password|master[-_]?password|"
            r"(?:(?<![A-Za-z0-9])pass(?:word|wd)?|(?<=[a-z])(?-i:Pass(?:word|wd)?))|(?:(?<![A-Za-z0-9])pwd|(?<=[a-z])(?-i:Pwd))|passphrase|credentials|webhook[-_]?secret|bearer[-_]?token|"
            r"serper[-_]?key|fernet[-_]?key|token|secret)(?:[-_][A-Za-z0-9_-]{1,24}|(?-i:(?<=[a-z0-9])[A-Z][A-Za-z0-9]{0,24})|\d{1,4})?(?:['\"])?(?:[ \t]{0,8}\])?(?:[ \t]{0,8}:[ \t]{0,8}(?:Final\[str\]|Optional\[str\]|str[ \t]*\|[ \t]*None|str|string|bytes))?[ \t]{0,32}[:=][ \t]{0,32}[fFrRbBuU]{0,2})('{1,3})((?:[^'\\\n]|\\[^\n]){6,})(\2)"
        ),
        "replace_assignment",
    ),
    _SecretPattern(
        "quoted_secret_assignment",
        re.compile(
            r"(?i)((?:(?<=^)|(?<=[\s,{(\[]))(?:(?:[A-Za-z0-9_$]+\.){0,4}|[A-Za-z0-9_$.]+\[[ \t]{0,8})(?:['\"])?[A-Za-z0-9_-]{0,40}(?:api[-_]?key|access[-_]?key|secret[-_]?key(?:[-_]base)?|app[-_]?secret|aws_secret_access_key|"
            r"access[-_]?token|auth[-_]?token|refresh[-_]?token|private[-_]?key|client[-_]?secret|jwt[-_]?secret|"
            r"signing[-_]?key|encryption[-_]?key|db[-_]?password|database[-_]?password|master[-_]?password|"
            r"(?:(?<![A-Za-z0-9])pass(?:word|wd)?|(?<=[a-z])(?-i:Pass(?:word|wd)?))|(?:(?<![A-Za-z0-9])pwd|(?<=[a-z])(?-i:Pwd))|passphrase|credentials|webhook[-_]?secret|bearer[-_]?token|"
            r"serper[-_]?key|fernet[-_]?key|token|secret)(?:[-_][A-Za-z0-9_-]{1,24}|(?-i:(?<=[a-z0-9])[A-Z][A-Za-z0-9]{0,24})|\d{1,4})?(?:['\"])?(?:[ \t]{0,8}\])?[ \t]{0,32}[:=][ \t]{0,32})(`)((?:[^`\\\n]|\\[^\n]){6,})(`)"
        ),
        "replace_assignment",
    ),
    # Unquoted .env, docker-compose `- KEY=val` & `- "KEY=val"`, INI, properties (`spring.datasource.password=`), YAML camelCase, Dockerfile ENV/ARG (R5-45, R6-35, R6-40, R7-24, R10-24)
    _SecretPattern(
        "env_secret_assignment",
        re.compile(
            r"(?m)^([ \t]{0,64}(?:-[ \t]{1,8}['\"]?)?(?:(?:export|ENV|ARG)[ \t]{1,16})?(?:"
            r"[A-Z0-9_]{0,40}(?:API_KEY|ACCESS_KEY|SECRET_KEY(?:_BASE)?|ENCRYPTION_KEY|SIGNING_KEY|SESSION_KEY|MAILGUN_KEY|SECRET|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_KEY|PASSWORD|PASSWD|_PASS|_PW|_PWD|_AUTH|GITHUB_TOKEN|STRIPE_KEY|PASSPHRASE|TOKEN|SERPER_KEY|FERNET_KEY)(?:_[A-Z0-9_]{1,24}|\d{1,4})?"
            r"|(?:[a-z][a-z0-9_.-]{0,40}[._-])?(?:aws_secret_access_key|aws_session_token|password|passwd|passphrase|pwd|db_password|db_pass|db_pwd|client_secret|api_key|api-key|secret_key|secret_key_base|app_secret|smtp_pass|bind_pw)(?:[_-][a-z0-9_-]{1,24}|\d{1,4})?"
            r"|[a-z][A-Za-z0-9]{0,24}(?:Password|Pass|Pwd|Secret|ApiKey|Token|PrivateKey)(?:(?-i:[A-Z][A-Za-z0-9]{0,24})|\d{1,4})?"
            r")[ \t]{0,32}[:=][ \t]{0,32})"
            r"([^\s#'\"\[\]()]{6,})(['\"]?)(?=[ \t]{0,64}(?:#[^\n]*)?$)"
        ),
        "replace_group2",
    ),
    # Dockerfile legacy space-separated `ENV SECRET_NAME <value>` (no '='; R5-45)
    _SecretPattern(
        "env_secret_assignment",
        re.compile(
            r"(?m)^([ \t]{0,64}ENV[ \t]{1,16}[A-Z0-9_]{0,40}(?:API_KEY|SECRET_KEY(?:_BASE)?|SECRET|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_KEY|PASSWORD|PASSWD|_PASS|_PW|_PWD|GITHUB_TOKEN|STRIPE_KEY|PASSPHRASE|TOKEN)[ \t]{1,16})"
            r"([^\s#'\"\[\]()=]{6,})(?=[ \t]{0,64}(?:#[^\n]*)?$)"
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


_PLACEHOLDER_CONN_PASSWORDS = frozenset(
    {
        "password",
        "pass",
        "passwd",
        "postgres",
        "root",
        "admin",
        "secret",
        "token",
        "changeme",
        "example",
        "your_password",
        "your-password",
        "mypassword",
        "tiger",
        "test",
        "dev",
        "local",
        "pw",
    }
)


_CONN_SCHEME_RE = re.compile(r"\b[A-Za-z][A-Za-z0-9+.-]{0,31}://")
_CONN_STOP_RE = re.compile(r"""[\s'"`]""")
_CONN_HOST_ATOM = (
    r"(?:"
    r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,251}[A-Za-z0-9_])?(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,251}[A-Za-z0-9_])?)*"
    r"|\[[0-9a-fA-F:]{2,45}\]"
    r"|\$\{[^}\r\n]{1,80}\}"
    r"|\$\([^)\s/@,]{1,64}\)"
    r"|#\{[^}\s/@,]{1,64}\}"
    r"|\{\{[^}\r\n]{1,64}\}\}"
    r"|\{[^}\s/@,]{0,64}\}"
    r"|\$[A-Za-z_][A-Za-z0-9_]{0,63}"
    r"|%(?:\([^)\s/'\"@,]{1,64}\))?s"
    r"|<[^>\s/'\"@,]{1,64}>"
    r")"
)
_CONN_PORT_OPT = (
    r"(?::(?:"
    r"\d{1,5}"
    r"|\$\{[^}\r\n]{1,64}\}"
    r"|\$\([^)\s/@,]{1,64}\)"
    r"|#\{[^}\s/@,]{1,64}\}"
    r"|\{\{[^}\r\n]{1,64}\}\}"
    r"|\{[^}\s/@,]{0,64}\}"
    r"|\$[A-Za-z_][A-Za-z0-9_]{0,63}"
    r"|%(?:\([^)\s/'\"@,]{1,64}\))?[ds]"
    r"|<[^>\s/'\"@,]{1,64}>"
    r"))?"
)
_CONN_HOST_ENTRY = rf"{_CONN_HOST_ATOM}{_CONN_PORT_OPT}"
_CONN_HOST_PORT_RE = re.compile(rf"^{_CONN_HOST_ENTRY}(?:,{_CONN_HOST_ENTRY}){{0,15}}$")
_CONN_AFTER_AT_RE = re.compile(rf"{_CONN_HOST_ENTRY}(?:,{_CONN_HOST_ENTRY}){{0,15}}(?:[/?#),;\]>'\"`\s]|$)")
_PORT_OR_PLACEHOLDER_RE = re.compile(
    r"^(?:\d{1,5}|%[ds]|\{[A-Za-z0-9_.-]{0,64}\}|\$\{[A-Za-z_][A-Za-z0-9_]{0,63}\}|\$\([A-Za-z_][A-Za-z0-9_]{0,63}\))$"
)


def _is_placeholder_connection_password(user_part: str, pw: str) -> bool:
    """R5-44, R6-38, R7-24, R7-29: Decide connection-string placeholder by password VALUE without exempting `%`/`$`/`{` substrings."""
    pw_s = pw.strip()
    pw_low = pw_s.lower()
    if _is_entire_template_value(pw_s):
        return True
    if _has_high_entropy_token_run(pw_s):
        return False
    if pw_low in _PLACEHOLDER_CONN_PASSWORDS:
        return True
    if len(set(pw_s)) <= 1:  # ****, xxxx, 0000
        return True
    u_low = user_part.strip().lower()
    if u_low and pw_low == u_low:
        return True
    return False


def _find_connection_string_password_spans(
    text: str,
    *,
    skip_placeholders: bool,
) -> list[tuple[int, int, str]]:
    """R7-29, R7-33, R8-12, R8-13: Linear Python parser for embedded connection-string passwords.

    1) Check authority before first `/`, `?`, `#`: if `@` is present, take the last `@` in authority
       (ignoring `sha256:` image digests) regardless of host template syntax (`%s`, `{}`, `${process.env["X"]}`, etc.).
    2) Fallback when authority has no `@`: skip if authority is a plain `host(:port)`, otherwise scan up to 8 `@`
       positions after `body_start` (catching passwords containing `/`, `?`, `#`) with per-span end/`@` caching for O(N) perf.
    """
    spans: list[tuple[int, int, str]] = []
    if "://" not in text or "@" not in text:
        return spans
    cached_stop = -1
    cached_first_at = -1
    cached_next_h = -2
    cached_fallback_at: dict[int, int] = {}
    for m in _CONN_SCHEME_RE.finditer(text):
        body_start = m.end()
        if body_start >= cached_stop:
            stop_m = _CONN_STOP_RE.search(text, body_start)
            cached_stop = stop_m.start() if stop_m else len(text)
            cached_first_at = text.find("@", body_start, cached_stop)
            cached_next_h = -2
            cached_fallback_at.clear()
        if cached_first_at == -1 or cached_first_at < body_start:
            # Re-check only if previous cached_first_at is behind body_start within the same span
            if cached_first_at != -1 and cached_first_at < body_start:
                cached_first_at = text.find("@", body_start, cached_stop)
            if cached_first_at == -1:
                continue
        body_end = cached_stop
        # Step 1: authority is the slice from body_start up to the first `/`, `?`, `#` (or body_end)
        # R10-27 & R11-16a: Do not treat Ruby `@#{...}` host interpolation as a URL `#` fragment; cache monotonically per span for O(N) perf
        slash_p = text.find("/", body_start, body_end)
        q_p = text.find("?", body_start, body_end)
        if cached_next_h == -2 or (cached_next_h != -1 and cached_next_h < body_start):
            found_h = -1
            h_search = body_start
            while h_search < body_end:
                cand_h = text.find("#", h_search, body_end)
                if cand_h == -1:
                    break
                if cand_h > body_start and text[cand_h - 1 : cand_h + 2] == "@#{":
                    close_b = text.find("}", cand_h + 2, body_end)
                    h_search = (close_b + 1) if close_b != -1 else body_end
                    continue
                found_h = cand_h
                break
            cached_next_h = found_h
        h_p = cached_next_h
        delims = [p for p in (slash_p, q_p, h_p) if p != -1]
        auth_end = min(delims) if delims else body_end

        at_abs = -1
        # Step 2 (R8-12): If authority contains `@`, take the LAST `@` in authority (any host shape except `sha256:` digest)
        if cached_first_at < auth_end:
            cand_at = text.rfind("@", body_start, auth_end)
            if cand_at > body_start:
                after_at = text[cand_at + 1 : auth_end]
                if after_at and not after_at.lower().startswith("sha256:"):
                    at_abs = cand_at
                else:
                    continue
        else:
            # Step 3 (R9-15 & R9-17 fallback for passwords containing `/`, `?`, `#`):
            # Skip plain no-userinfo `host(:port)` or port/placeholder before first `/`
            head = text[body_start:auth_end]
            if _CONN_HOST_PORT_RE.fullmatch(head):
                continue
            if ":" in head:
                after_first_colon = head.split(":", 1)[1]
                if _PORT_OR_PLACEHOLDER_RE.fullmatch(after_first_colon):
                    continue
            search_from = cached_first_at
            if search_from in cached_fallback_at:
                at_abs = cached_fallback_at[search_from]
            else:
                line_end = text.find("\n", body_start)
                if line_end == -1:
                    line_end = len(text)
                cur_s = search_from
                tried = 0
                found_at = -1
                while cur_s < body_end and tried < 8:
                    pos = text.find("@", cur_s, body_end)
                    if pos == -1:
                        break
                    tried += 1
                    if text[pos + 1 : pos + 8].lower() != "sha256:" and _CONN_AFTER_AT_RE.match(
                        text, pos + 1, line_end
                    ):
                        found_at = pos
                        break
                    cur_s = pos + 1
                cached_fallback_at[search_from] = found_at
                at_abs = found_at

        if at_abs <= body_start:
            continue
        colon_abs = text.find(":", body_start, at_abs)
        if colon_abs == -1:
            continue
        user_part = text[body_start:colon_abs]
        if any(c in user_part for c in "/?#"):
            continue
        pw_start = colon_abs + 1
        pw_end = at_abs
        pw = text[pw_start:pw_end]
        if not pw:
            continue
        if _is_code_or_already_redacted(pw, pattern_name="connection_string_password"):
            continue
        if skip_placeholders and _is_placeholder_connection_password(user_part, pw):
            continue
        spans.append((pw_start, pw_end, pw))
    return spans


_HIGH_ENTROPY_RUN_RE = re.compile(r"[A-Za-z0-9+/=_-]{12,}")
_PATH_ENTROPY_RUN_RE = re.compile(r"[A-Za-z0-9+=_-]{20,}")
_SHELL_DEFAULT_EXPANSION_RE = re.compile(r"^\$\{([A-Za-z_][A-Za-z0-9_]*)(:-|:=|-)([^}]*)\}$")
_SHELL_ERROR_EXPANSION_RE = re.compile(r"^\$\{([A-Za-z_][A-Za-z0-9_]*)(:\?|\?)[^}]*\}$")


def _unwrap_shell_default_value(stripped: str) -> tuple[bool, str]:
    """R8-20: For `${NAME:-val}` / `${NAME-val}` / `${NAME:=val}`, return (True, val); else (False, stripped)."""
    m = _SHELL_DEFAULT_EXPANSION_RE.fullmatch(stripped)
    if m:
        return True, m.group(3)
    return False, stripped


def _has_high_entropy_token_run(val: str) -> bool:
    """R7-24 Policy 3: True if `val` contains >=12 contiguous [A-Za-z0-9+/=_-] chars with digit + upper + lower."""
    for m in _HIGH_ENTROPY_RUN_RE.finditer(val):
        run = m.group(0)
        if any(c.isdigit() for c in run) and any("A" <= c <= "Z" for c in run) and any("a" <= c <= "z" for c in run):
            return True
    return False


def _has_path_segment_high_entropy_run(val: str) -> bool:
    """R8-18: For non-secret keys or path/URL values, require a >=20-char [A-Za-z0-9+=_-] mixed-case+digit run within a single `/ . ? & # :` segment."""
    for seg in re.split(r"[/.?&#:]", val):
        if len(seg) < 20:
            continue
        for m in _PATH_ENTROPY_RUN_RE.finditer(seg):
            run = m.group(0)
            if any(c.isdigit() for c in run) and any("A" <= c <= "Z" for c in run) and any("a" <= c <= "z" for c in run):
                return True
    return False


def _is_entire_template_value(stripped: str) -> bool:
    """R7-24 Policy 1 & R8-14 & R8-20: True only when the ENTIRE value is a template/placeholder wrapper (excluding non-empty `${VAR:-default}`)."""
    if not stripped:
        return True
    # R8-20: `${VAR:-val}` / `${VAR-val}` / `${VAR:=val}` with non-empty default is NOT a safe template; empty default or `${VAR:?err}` IS safe.
    is_sh_def, sh_val = _unwrap_shell_default_value(stripped)
    if is_sh_def:
        return sh_val.strip() == ""
    if _SHELL_ERROR_EXPANSION_RE.fullmatch(stripped):
        return True
    if (
        (stripped.startswith("<") and stripped.endswith(">") and ">" not in stripped[1:-1])
        or (stripped.startswith("[") and stripped.endswith("]") and "]" not in stripped[1:-1])
        or (stripped.startswith("{") and stripped.endswith("}") and "}" not in stripped[1:-1])
        or (stripped.startswith("${") and stripped.endswith("}") and "}" not in stripped[2:-1])
        or (stripped.startswith("${{") and stripped.endswith("}}"))
        or (stripped.startswith("$(") and stripped.endswith(")") and ")" not in stripped[2:-1])
        or (stripped.startswith("{{") and stripped.endswith("}}") and "}}" not in stripped[2:-2])
        or (stripped.startswith("#{") and stripped.endswith("}") and "}" not in stripped[2:-1])
    ):
        return True
    if re.fullmatch(r"\$[A-Z_][A-Z0-9_]*", stripped):
        return True
    # R8-14: printf / Python / Windows / format placeholders
    if re.fullmatch(r"%(?:[sdv]|\([^)\s]+\)[sdv])", stripped):
        return True
    if re.fullmatch(r"%[A-Za-z_][A-Za-z0-9_]*%", stripped):
        return True
    if re.fullmatch(r"\{\d*\}", stripped):
        return True
    return False


_NON_SECRET_KEY_SUFFIXES: tuple[str, ...] = (
    "_file",
    "_path",
    "_url",
    "_uri",
    "_name",
    "_dir",
    "_hasher",
    "_header",
    "_backend",
    "_algorithm",
    "_method",
    "_length",
    "_min_length",
    "_parallelism",
    "_type",
    "_scheme",
    "_field",
    "_label",
    "_description",
    "_msg",
    "_error",
    "_help",
    "_example",
    "_tokenizer",
    "_cache_dir",
    "secretname",
    "secret_name",
    "secretref",
    "secret_ref",
)

_NON_SECRET_KEY_EXACT: frozenset[str] = frozenset(
    {
        "tokenurl",
        "token_url",
        "csrf_token",
        "grant_type",
        "auth_scheme",
        "existingsecret",
        "existing_secret",
        "existingsecretpasswordkey",
        "adminpasswordkey",
        "imagepullsecret",
        "imagepullsecrets",
        "image_pull_secret",
        "image_pull_secrets",
        "tlssecret",
        "tls_secret",
        "passwordsecret",
        "password_secret",
    }
)

_AUTH_FLAG_VALUES: frozenset[str] = frozenset(
    {
        "enabled",
        "disabled",
        "true",
        "false",
        "on",
        "off",
        "none",
        "basic",
        "required",
        "optional",
        "digest",
        "ntlm",
        "oauth",
        "oidc",
    }
)


def _extract_assigned_key_name_raw(prefix_group: str) -> str:
    """Extract key identifier preserving case from group(1) of an assignment regex."""
    s = prefix_group.strip()
    s = re.sub(r"[:=]\s*[fFrRbBuU]{0,2}$", "", s).strip()
    s = re.sub(r":\s*(?:Final\[str\]|Optional\[str\]|str\s*\|\s*None|str|string|bytes)$", "", s, flags=re.I).strip()
    s = re.sub(r"\]$", "", s).strip()
    if "[" in s:
        s = s.rsplit("[", 1)[1]
    s = re.sub(r"^(?:-\s*['\"]?|(?:export|ENV|ARG)\s+)", "", s, flags=re.I).strip()
    s = s.strip("'\" ")
    if "." in s:
        s = s.rsplit(".", 1)[1]
    return s


def _extract_assigned_key_name(prefix_group: str) -> str:
    """Extract normalized lowercase key identifier from group(1) of an assignment regex."""
    return _extract_assigned_key_name_raw(prefix_group).lower()


# R9-12 & R10-25: Expanded last-segment metadata denylist (51 Round-9 words + 36 Round-10 configuration nouns).
_METADATA_KEY_LAST_WORDS: frozenset[str] = frozenset(
    {
        "id",
        "ids",
        "arn",
        "alias",
        "name",
        "role",
        "mechanism",
        "source",
        "provider",
        "policy",
        "model",
        "url",
        "uri",
        "path",
        "file",
        "dir",
        "audience",
        "issuer",
        "encoding",
        "encoder",
        "algorithm",
        "alg",
        "type",
        "header",
        "prefix",
        "suffix",
        "length",
        "ttl",
        "expiry",
        "expire",
        "expires",
        "expiration",
        "lifetime",
        "timeout",
        "seconds",
        "minutes",
        "hours",
        "days",
        "endpoint",
        "region",
        "version",
        "enabled",
        "required",
        "format",
        "field",
        "param",
        "scope",
        "scopes",
        "location",
        "method",
        "mode",
        # R10-25 additions (36 words)
        "domain",
        "user",
        "username",
        "realm",
        "host",
        "server",
        "db",
        "database",
        "env",
        "var",
        "variable",
        "storage",
        "store",
        "cache",
        "service",
        "namespace",
        "project",
        "manager",
        "engine",
        "backend",
        "backends",
        "base",
        "regex",
        "pattern",
        "symbol",
        "limit",
        "claim",
        "query",
        "rotation",
        "validation",
        "complexity",
        "permissions",
        "template",
        "placeholder",
        "label",
        "hasher",
        # R11-15 additions (6 words)
        "counter",
        "algo",
        "hint",
        "rules",
        "address",
        "at",
    }
)

# R11-13: When one of these 7 words directly follows a non-`auth` secret word, require credential-like value (Rule 3) instead of demoting to metadata
_CRED_AFTER_NON_AUTH_CORE_WORDS: frozenset[str] = frozenset(
    {
        "user",
        "db",
        "database",
        "service",
        "server",
        "host",
        "base",
    }
)

_TRAILING_ENV_WORDS: frozenset[str] = frozenset(
    {
        "prod",
        "production",
        "staging",
        "stage",
        "dev",
        "development",
        "test",
        "testing",
        "qa",
        "uat",
        "live",
        "sandbox",
        "local",
        "old",
        "new",
        "primary",
        "secondary",
        "backup",
        "current",
        "previous",
        "next",
        "default",
        "fallback",
    }
)
_SECRET_CORE_SINGLE_WORDS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "pass",
        "pwd",
        "pw",
        "passphrase",
        "secret",
        "token",
        "apikey",
        "credentials",
        "credential",
        "auth",
    }
)
_SECRET_KEY_COMPOUND_FIRST: frozenset[str] = frozenset(
    {
        "api",
        "secret",
        "access",
        "private",
        "signing",
        "encryption",
        "session",
        "mailgun",
        "serper",
        "fernet",
        "stripe",
        "master",
        "jwt",
        "hmac",
        "app",
        "client",
        "webhook",
        "auth",
    }
)
_TRAILING_VERSION_DIGIT_RE = re.compile(r"^v?\d+$")
# R11-13 & R11-16b: Require letters-only final label for hostname/email exclusions and non-backtracking email regex
_CRED_HOSTNAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.[a-z]{2,63}$",
    re.IGNORECASE,
)
_CRED_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s.]+(?:\.[^@\s.]+)*\.[A-Za-z]{2,63}$")
_CRED_REL_PATH_RE = re.compile(r"^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+$")
_QUOTED_ISO_DATE_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?)?$"
)
_QUOTED_ETH_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_QUOTED_NONCRED_SEG_RE = re.compile(r"^(?:[A-Za-z]+|\d+|[A-Za-z]+\d+)$")


def _split_key_words(raw_key: str) -> list[str]:
    """R10-24 & R10-25: Split snake_case, kebab-case, camelCase/PascalCase, and trailing digits into lowercase words."""
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", raw_key)
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", s)
    s = re.sub(r"([A-Za-z])(\d+)$", r"\1_\2", s)
    return [w.lower() for w in re.split(r"[^A-Za-z0-9]+", s) if w]


def _last_key_word(raw_key: str) -> str:
    """R9-12: Extract lowercase last word across snake_case, kebab-case, and camelCase/PascalCase."""
    words = _split_key_words(raw_key)
    return words[-1] if words else ""


def _classify_secret_key(prefix_group: str) -> str:
    """R10-24 & R10-25 unified key classifier across quoted and unquoted assignments.

    Returns one of:
    - "core": key ends in a secret word/compound (e.g. `JWT_SECRET_KEY`, `dbPassword`, `SECRET_KEY_BASE`).
    - "trailing_env": trailing words after the last secret word are strictly env/version/digits (`DB_PASSWORD_PROD`, `apiKey2`).
    - "metadata": exact non-secret key, non-secret suffix, or last word in `_METADATA_KEY_LAST_WORDS`.
    - "trailing_other": other words follow the last secret word (`API_KEY_OPENAI`, `DB_PASSWORD_MAIN`, `SECURITY_PASSWORD_SALT`).
    """
    raw_key = _extract_assigned_key_name_raw(prefix_group)
    key = raw_key.lower()
    if not key:
        return "core"
    if key in _NON_SECRET_KEY_EXACT:
        return "metadata"
    words = _split_key_words(raw_key)
    if not words:
        return "core"
    # Find the rightmost index of a secret core word or secret compound (`api_key`, `secret_key_base`, etc.)
    last_core_idx = -1
    for i, w in enumerate(words):
        if w in _SECRET_CORE_SINGLE_WORDS:
            last_core_idx = i
        elif w == "key" and i >= 1 and words[i - 1] in _SECRET_KEY_COMPOUND_FIRST:
            last_core_idx = i
        elif w == "base" and i >= 2 and words[i - 2] == "secret" and words[i - 1] == "key":
            last_core_idx = i
    if last_core_idx == -1:
        if any(key.endswith(suf) for suf in _NON_SECRET_KEY_SUFFIXES) or words[-1] in _METADATA_KEY_LAST_WORDS:
            return "metadata"
        return "core"
    if last_core_idx == len(words) - 1:
        return "core"
    trailing = words[last_core_idx + 1 :]
    # R11-13: Single trailing word in `{user, db, database, service, server, host, base}` right after a non-`auth` secret word -> Rule 3
    if (
        len(trailing) == 1
        and trailing[0] in _CRED_AFTER_NON_AUTH_CORE_WORDS
        and words[last_core_idx] != "auth"
    ):
        return "trailing_other"
    # Rule 2: Metadata denylist (last word or legacy non-secret suffix)
    if any(key.endswith(suf) for suf in _NON_SECRET_KEY_SUFFIXES) or words[-1] in _METADATA_KEY_LAST_WORDS:
        return "metadata"
    # Rule 1: All trailing words are env/version/digits
    if all(w in _TRAILING_ENV_WORDS or bool(_TRAILING_VERSION_DIGIT_RE.fullmatch(w)) for w in trailing):
        return "trailing_env"
    # Rule 3: Other trailing words (e.g. `MAIN`, `OPENAI`, `SALT`, `APP`) -> credential-like value required
    return "trailing_other"


def _looks_credential_like_value(stripped: str, *, is_quoted: bool = False) -> bool:
    """R10-24, R10-25, R11-13, R11-15 Rule 3: True iff value looks credential-like."""
    if len(stripped) < 8 or any(c.isspace() for c in stripped):
        return False
    if not (any(c.isalpha() for c in stripped) and any(c.isdigit() for c in stripped)):
        return False
    if is_quoted:
        if not stripped.isascii():
            return False
        if "|" in stripped or "{" in stripped:
            return False
        if _QUOTED_ISO_DATE_RE.fullmatch(stripped) or _QUOTED_ETH_ADDR_RE.fullmatch(stripped):
            return False
        segs = [seg for seg in re.split(r"[^A-Za-z0-9]+", stripped) if seg]
        if len(segs) >= 2 and all(_QUOTED_NONCRED_SEG_RE.fullmatch(seg) for seg in segs):
            return False
    if _PATH_OR_URL_VALUE_RE.match(stripped) or _CRED_REL_PATH_RE.fullmatch(stripped):
        return False
    if _CRED_HOSTNAME_RE.fullmatch(stripped):
        return False
    if stripped.count("@") == 1 and _CRED_EMAIL_RE.fullmatch(stripped):
        return False
    return True


def _is_non_secret_key(prefix_group: str) -> bool:
    """R6-38, R7-24, R7-27, R9-12, R10-25: Exclude metadata/K8s-ref keys."""
    return _classify_secret_key(prefix_group) == "metadata"


def _norm_key_val_cmp(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


_BENIGN_TECH_WORDS: frozenset[str] = frozenset(
    {
        "oauth2",
        "oauth1",
        "oauth2.0",
        "base64",
        "base32",
        "base58",
        "sha256",
        "sha384",
        "sha512",
        "sha-256",
        "sha-512",
        "hs256",
        "rs256",
        "es256",
        "argon2",
        "argon2id",
        "pbkdf2",
        "ed25519",
        "x25519",
        "aes128",
        "aes256",
        "aes-256",
        "rsa2048",
        "rsa4096",
        "iso8601",
        "utf-16",
    }
)
_BENIGN_TECH_WORD_RE = re.compile(r"^(?:\d+-[a-z]+|rfc\d+)$")
_SEMVER_RANGE_RE = re.compile(
    r"^(?:"
    r"workspace:(?:\*|\^|~|(?:(?:\^|~|>=|<=|>|<|=)?\d+(?:\.(?:\d+|x|\*)){0,2}(?:-[0-9A-Za-z.-]+)?))"
    r"|catalog:(?:[A-Za-z0-9_.-]{0,64})"
    r"|npm:(?:(?:@[A-Za-z0-9._-]+/)?[A-Za-z0-9._-]+@)?(?:\*|\^|~|latest|(?:(?:\^|~|>=|<=|>|<|=)?\d+(?:\.(?:\d+|x|\*)){0,2}(?:-[0-9A-Za-z.-]+)?))"
    r"|latest|\*"
    r"|(?:\^|~|>=|<=|>|<|=)?\d+(?:\.(?:\d+|x|\*)){0,2}(?:-[0-9A-Za-z.-]+)?(?:\s+(?:\^|~|>=|<=|>|<|=)?\d+(?:\.(?:\d+|x|\*)){0,2}(?:-[0-9A-Za-z.-]+)?)*"
    r")$",
    re.IGNORECASE,
)
_PATH_OR_URL_VALUE_RE = re.compile(r"^(?:/|\./|\.\./|~/|[A-Za-z]:[\\/]|[A-Za-z][A-Za-z0-9+.-]{0,31}://)")


def _is_non_secret_message_phrase(stripped: str) -> bool:
    """R7-32, R8-16, R9-18 Policy 4: Whitespace-containing value is exempted as prose/message iff no non-benign sub-token (split on - / # . :) has length >= 6 with both a letter and a digit."""
    words = [w for w in stripped.split() if w]
    if len(words) < 2:
        return False
    for w in words:
        cleaned = w.strip(".,!?;:'\"()[]{}")
        if not cleaned:
            continue
        low_c = cleaned.lower()
        if low_c in _BENIGN_TECH_WORDS or _BENIGN_TECH_WORD_RE.fullmatch(low_c):
            continue
        for sub in re.split(r"[-/#.:]+", cleaned):
            sub_c = sub.strip(".,!?;:'\"()[]{}")
            if not sub_c:
                continue
            low_s = sub_c.lower()
            if low_s in _BENIGN_TECH_WORDS or _BENIGN_TECH_WORD_RE.fullmatch(low_s):
                continue
            if len(sub_c) >= 6 and any(ch.isalpha() for ch in sub_c) and any(ch.isdigit() for ch in sub_c):
                return False
    return True


def _is_placeholder_value_for_key(
    prefix_group: str,
    value: str,
    pattern_name: str,
    *,
    allow_semver_exemption: bool = False,
) -> bool:
    """R6-38, R7-24, R7-27, R8-14..R8-20, R9-13: Strict entire-value placeholder & key-ref check with scoped high-entropy override."""
    stripped = value.strip()
    if not stripped:
        return True
    # R8-20: Unwrap `${VAR:-default}` / `${VAR-default}` / `${VAR:=default}` and evaluate the default value itself
    is_sh_def, sh_inner = _unwrap_shell_default_value(stripped)
    if is_sh_def:
        stripped = sh_inner.strip()
        if not stripped:
            return True
    low = stripped.lower()
    if _is_entire_template_value(stripped):
        return True
    # R8-32 & R9-13: Semver version ranges ONLY inside dependency manifests
    if allow_semver_exemption and _SEMVER_RANGE_RE.fullmatch(stripped):
        return True
    raw_key = _extract_assigned_key_name_raw(prefix_group)
    key = raw_key.lower()
    # R8-17: Fetch API `credentials: "include" | "same-origin" | "omit"`
    if key == "credentials" and low in ("include", "same-origin", "omit"):
        return True
    key_kind = _classify_secret_key(prefix_group)
    is_non_sec_key = key_kind == "metadata"
    is_quoted = pattern_name == "quoted_secret_assignment"
    # R11-15: Quoted 0x-prefixed 40-hex contract/wallet addresses and non-credential trailing-key values (e.g. `X-aws-ec2-metadata-token`) are exempt before high-entropy override
    if is_quoted and key_kind in ("metadata", "trailing_other") and _QUOTED_ETH_ADDR_RE.fullmatch(stripped):
        return True
    if is_quoted and key_kind == "trailing_other" and not _looks_credential_like_value(stripped, is_quoted=True):
        return True
    is_path_or_url = bool(_PATH_OR_URL_VALUE_RE.match(stripped))
    # R7-24 Policy 3 & R8-18: For non-secret keys or path/URL values, require a >=20-char single-segment mixed-case+digit run; otherwise >=12 chars.
    has_high_entropy = (
        _has_path_segment_high_entropy_run(stripped)
        if (is_non_sec_key or is_path_or_url)
        else _has_high_entropy_token_run(stripped)
    )
    if has_high_entropy:
        if low.startswith(("sk-fake-", "sk-your-", "sk-xxx", "test-secret-", "fake-", "fake_", "dummy", "changeme", "placeholder", "example")):
            return True
        return False
    # R7-27 & R11-15: `*_AUTH` or camelCase `*Auth` boolean/mode flags (REQUIRE_AUTH=enabled, enablePasswordAuth: disabled)
    if _last_key_word(raw_key) == "auth" and low in _AUTH_FLAG_VALUES:
        return True
    if is_non_sec_key:
        return True
    # R10-24, R10-25, R11-15 Rule 3: Trailing non-env/non-metadata words require a credential-like value
    if key_kind == "trailing_other" and not _looks_credential_like_value(stripped, is_quoted=is_quoted):
        return True
    # Paths / URLs / vault refs (only reached when NO >=20-char segment entropy run is present)
    if is_path_or_url or stripped.startswith(("!env", "!ENV", "vault:")):
        return True
    # Python forward-ref string type annotations (e.g. `token: "contextvars.Token[Span[Any] | None]"`)
    if pattern_name == "quoted_secret_assignment" and _TYPE_ANNOTATION_RE.match(stripped):
        return True
    # R7-32 & R8-16 Policy 4: Natural-language UI labels / messages
    if " " in stripped or "\t" in stripped:
        if _is_non_secret_message_phrase(stripped):
            return True
        return False
    # Repeated character masks (xxxx, ****) or pure ellipsis placeholder (`sk-...`)
    if len(set(stripped)) <= 1 or stripped in ("...", "sk-...", "pk-..."):
        return True
    # Value equals key name ignoring case/separators (e.g. PASSWORD="password", ACCESS_TOKEN="accessToken")
    if key and _norm_key_val_cmp(stripped) == _norm_key_val_cmp(key):
        return True
    return _is_placeholder(stripped, pattern_name=pattern_name)


_CODE_ONLY_SKIP_PREFIXES = (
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


def _is_code_or_already_redacted(value: str, *, pattern_name: str = "") -> bool:
    """Minimal skip predicate for Layer 2 snippet masking (R5-45 & R8-20: never skip `${VAR:-secret}` defaults)."""
    stripped = value.strip()
    low = stripped.lower()
    if low.startswith(REDACTED_TOKEN.lower()):
        return len(stripped) - len(REDACTED_TOKEN) < 8
    is_sh_def, sh_val = _unwrap_shell_default_value(stripped)
    if is_sh_def:
        return sh_val.strip() == ""
    if _ENV_TEMPLATE_RE.match(stripped):
        return True
    if any(low.startswith(p) for p in _CODE_ONLY_SKIP_PREFIXES):
        return True
    if pattern_name == "quoted_secret_assignment" and _TYPE_ANNOTATION_RE.match(stripped):
        return True
    if pattern_name == "env_secret_assignment":
        if stripped.endswith((",", ")", ":")) or "(" in stripped or _PURE_NUMERIC_RE.match(stripped):
            return True
        if low in ("none", "true", "false", "null", "undefined", "str", "int", "bytes", "string", "number", "boolean"):
            return True
    return False


_ENV_TEMPLATE_RE = re.compile(r"^(?:\$\{[A-Za-z0-9_.]+\}|\$\{[A-Za-z0-9_.]+:\?[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*|\{\{[^}]+\}\})$")
_PURE_NUMERIC_RE = re.compile(r"^-?\d+(?:\.\d+)?$")
_TYPE_ANNOTATION_RE = re.compile(r"^[A-Za-z_][\w.]*\[[^\n]+\]$")
_EXACT_PLACEHOLDER_VALUES: frozenset[str] = frozenset(
    {
        "none",
        "null",
        "xxx",
        "test",
        "empty",
        "not-needed",
        "no-key",
        "ollama",
        "lm-studio",
        "sk-no-key-required",
        "anything",
        "unused",
        "dummy",
        "bearer",
        "x-api-key",
        "csrftoken",
        "session_token",
        "auth_token",
        "auth-token",
        "access_token",
        "refresh_token",
        "id_token",
        "client_credentials",
        "authorization_code",
        "password",
        "secret",
        "token",
        "argon2id",
        "vault",
        "rs256",
        "hs256",
        "postgres",
        "token-abc123",
        "__host-token",
    }
)


def _is_placeholder(value: str, *, pattern_name: str = "") -> bool:
    stripped = value.strip()
    low = stripped.lower()
    if low in _EXACT_PLACEHOLDER_VALUES:
        return True
    if low.startswith(("sk-fake-", "sk-your-", "sk-xxx", "test-secret-", "fake-", "fake_", "dummy", "changeme", "placeholder", "example")):
        return True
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


_PEM_BEGIN_RE = re.compile(r"-----BEGIN(?: [A-Z0-9]+)* PRIVATE KEY(?: BLOCK)?-----")
_PEM_END_RE = re.compile(r"-----END(?: [A-Z0-9]+)* PRIVATE KEY(?: BLOCK)?-----")


def find_pem_private_key_lines(lines: list[str]) -> set[int]:
    """Return 0-indexed line numbers inside any PEM/PGP private key block (BEGIN..END or BEGIN..EOF)."""
    pem_lines: set[int] = set()
    in_pem = False
    for idx, line in enumerate(lines):
        has_begin = bool(_PEM_BEGIN_RE.search(line))
        has_end = bool(_PEM_END_RE.search(line))
        if has_begin:
            pem_lines.add(idx)
            if not has_end:
                in_pem = True
        elif in_pem:
            pem_lines.add(idx)
            if has_end:
                in_pem = False
    return pem_lines


_TF_SECRET_VAR_OPEN_RE = re.compile(
    r'(?i)^\s*variable\s+"([^"]*(?:secret|token|passw|pwd|passphrase|api[_-]?key|private[_-]?key|credential)[^"]*)"\s*\{'
)
_TF_VAR_DEFAULT_RE = re.compile(r'^([ \t]*default[ \t]*=[ \t]*")((?:[^"\\\n]|\\[^\n])+)(")')


def find_tf_secret_var_default_lines(lines: list[str]) -> set[int]:
    """Return 0-indexed line numbers of `default = "..."` inside Terraform secret-named variable blocks (R5-45)."""
    secret_default_lines: set[int] = set()
    in_secret_var = False
    depth = 0
    for idx, line in enumerate(lines):
        if not in_secret_var:
            if _TF_SECRET_VAR_OPEN_RE.match(line):
                in_secret_var = True
                depth = line.count("{") - line.count("}")
                if depth <= 0:
                    in_secret_var = False
            continue
        if _TF_VAR_DEFAULT_RE.match(line):
            secret_default_lines.add(idx)
        depth += line.count("{") - line.count("}")
        if depth <= 0:
            in_secret_var = False
    return secret_default_lines


# Layer 2 (D13 / B-9 / A-10 / R5-45): broad redaction-only patterns used ONLY to mask code snippet lines (never emit risk facts).
# Includes private[-_]?key and limits auth matching so `author` / `authority` are never masked.
_BROAD_SNIPPET_KEY_CORE = (
    r"(?:secret|token|passw[a-z]{0,12}|db[-_]?pass|pwd|passphrase|credential[s]?|api[-_]?key|private[-_]?key|"
    r"authorization|auth[-_]?token|(?:(?<=^)|(?<=[\s'\"_.-]))auth(?=$|[\s'\"_.:=-]))"
)
_OPTIONAL_TYPE_ANN = r"(?:[ \t]{0,16}:[ \t]{0,16}[A-Za-z0-9_<>\[\]|.? ]{1,40})?"
_BROAD_SNIPPET_DQ_RE = re.compile(
    rf"(?i)((?:(?<=^)|(?<=[\s,{{(\[]))(?:[A-Za-z0-9_$.]+\[[ \t]{{0,8}})?(?:['\"])?[A-Za-z0-9_.-]{{0,40}}{_BROAD_SNIPPET_KEY_CORE}[A-Za-z0-9_.-]{{0,30}}(?:['\"])?(?:[ \t]{{0,8}}\])?{_OPTIONAL_TYPE_ANN}[ \t]{{0,32}}[:=][ \t]{{0,32}})"
    r'(")((?:[^"\\\n]|\\[^\n])+)(")'
)
_BROAD_SNIPPET_SQ_RE = re.compile(
    rf"(?i)((?:(?<=^)|(?<=[\s,{{(\[]))(?:[A-Za-z0-9_$.]+\[[ \t]{{0,8}})?(?:['\"])?[A-Za-z0-9_.-]{{0,40}}{_BROAD_SNIPPET_KEY_CORE}[A-Za-z0-9_.-]{{0,30}}(?:['\"])?(?:[ \t]{{0,8}}\])?{_OPTIONAL_TYPE_ANN}[ \t]{{0,32}}[:=][ \t]{{0,32}})"
    r"(')((?:[^'\\\n]|\\[^\n])+)(')"
)
_BROAD_SNIPPET_BT_RE = re.compile(
    rf"(?i)((?:(?<=^)|(?<=[\s,{{(\[]))(?:[A-Za-z0-9_$.]+\[[ \t]{{0,8}})?(?:['\"])?[A-Za-z0-9_.-]{{0,40}}{_BROAD_SNIPPET_KEY_CORE}[A-Za-z0-9_.-]{{0,30}}(?:['\"])?(?:[ \t]{{0,8}}\])?{_OPTIONAL_TYPE_ANN}[ \t]{{0,32}}[:=][ \t]{{0,32}})"
    r"(`)((?:[^`\\\n]|\\[^\n])+)(`)"
)
_BROAD_SNIPPET_ENVIRON_SET_DQ_RE = re.compile(
    rf"(?i)(os\.environ\[[ \t]{{0,8}}['\"][A-Za-z0-9_.-]{{0,40}}{_BROAD_SNIPPET_KEY_CORE}[A-Za-z0-9_.-]{{0,30}}['\"][ \t]{{0,8}}\][ \t]{{0,16}}=[ \t]{{0,16}})"
    r'(")((?:[^"\\\n]|\\[^\n])+)(")'
)
_BROAD_SNIPPET_ENVIRON_SET_SQ_RE = re.compile(
    rf"(?i)(os\.environ\[[ \t]{{0,8}}['\"][A-Za-z0-9_.-]{{0,40}}{_BROAD_SNIPPET_KEY_CORE}[A-Za-z0-9_.-]{{0,30}}['\"][ \t]{{0,8}}\][ \t]{{0,16}}=[ \t]{{0,16}})"
    r"(')((?:[^'\\\n]|\\[^\n])+)(')"
)
_BROAD_SNIPPET_UNQUOTED_RE = re.compile(
    rf"(?im)^([ \t]{{0,64}}(?:-[ \t]{{1,8}})?(?:(?:export|ENV|ARG)[ \t]{{1,16}})?[A-Za-z0-9_.-]{{0,40}}{_BROAD_SNIPPET_KEY_CORE}[A-Za-z0-9_.-]{{0,30}}[ \t]{{0,32}}[:=][ \t]{{0,32}})"
    r"([^\s#'\"][^\n#]{0,500}?)(?=[ \t]{0,64}(?:#[^\n]*)?$)"
)
_BROAD_SNIPPET_CONFIG_EOL_RE = re.compile(
    rf"(?im)^([ \t]{{0,64}}(?:-[ \t]{{1,8}})?(?:(?:export|ENV|ARG)[ \t]{{1,16}})?[A-Za-z0-9_.-]{{0,40}}{_BROAD_SNIPPET_KEY_CORE}[A-Za-z0-9_.-]{{0,30}}[ \t]{{0,32}}[:=][ \t]{{0,32}})"
    r"([^\s][^\n]*)$"
)
_BROAD_DOCKER_ENV_SPACE_RE = re.compile(
    rf"(?im)^([ \t]{{0,64}}ENV[ \t]{{1,16}}[A-Za-z0-9_.-]{{0,40}}{_BROAD_SNIPPET_KEY_CORE}[A-Za-z0-9_.-]{{0,30}}[ \t]{{1,16}})([^\s#'\"=][^\n#]{{0,500}}?)(?=[ \t]{{0,64}}(?:#[^\n]*)?$)"
)
_LIBPQ_DSN_SECRET_RE = re.compile(
    r"(?i)((?:^|[\s'\"])(?:password|passwd|pwd)[ \t]*=[ \t]*)([^\s'\"`,;]+)"
)
_NETRC_MULTILINE_PASS_RE = re.compile(r"(?im)^([ \t]*password[ \t]+)([^\s#:=\(\[\{][^\s#]*)")
_XML_SECRET_TAG_RE = re.compile(
    r"(?i)(<(?:password|passwd|secret|token|api[_-]?key|private[_-]?key)>)([^<\n]+)(</)"
)

# A-10 Layer 2: env fallback literals (os.getenv/environ.get/setdefault, `or "..."`, JS `|| "..."` / `?? "..."`)
_ENV_FALLBACK_CALL_DQ_RE = re.compile(
    r'(\b(?:os\.getenv|os\.environ\.get|os\.environ\.setdefault)\([ \t]{0,8}[\'"][A-Za-z0-9_]{1,80}[\'"][ \t]{0,8},[ \t]{0,8})(")((?:[^"\\\n]|\\[^\n])+)(")'
)
_ENV_FALLBACK_CALL_SQ_RE = re.compile(
    r"(\b(?:os\.getenv|os\.environ\.get|os\.environ\.setdefault)\([ \t]{0,8}['\"][A-Za-z0-9_]{1,80}['\"][ \t]{0,8},[ \t]{0,8})(')((?:[^'\\\n]|\\[^\n])+)(')"
)
_ENV_FALLBACK_OR_DQ_RE = re.compile(
    r'(\b(?:os\.getenv\([^)\n]{1,100}\)|os\.environ\.get\([^)\n]{1,100}\)|os\.environ\[[^\]\n]{1,100}\])[ \t]{0,16}\bor\b[ \t]{0,16})(")((?:[^"\\\n]|\\[^\n])+)(")'
)
_ENV_FALLBACK_OR_SQ_RE = re.compile(
    r"(\b(?:os\.getenv\([^)\n]{1,100}\)|os\.environ\.get\([^)\n]{1,100}\)|os\.environ\[[^\]\n]{1,100}\])[ \t]{0,16}\bor\b[ \t]{0,16})(')((?:[^'\\\n]|\\[^\n])+)(')"
)
_JS_ENV_FALLBACK_DQ_RE = re.compile(
    r'(\bprocess\.env(?:\.[A-Za-z0-9_]{1,80}|\[[^\]\n]{1,100}\])[ \t]{0,16}(?:\|\||\?\?)[ \t]{0,16})(")((?:[^"\\\n]|\\[^\n])+)(")'
)
_JS_ENV_FALLBACK_SQ_RE = re.compile(
    r"(\bprocess\.env(?:\.[A-Za-z0-9_]{1,80}|\[[^\]\n]{1,100}\])[ \t]{0,16}(?:\|\||\?\?)[ \t]{0,16})(')((?:[^'\\\n]|\\[^\n])+)(')"
)
_JS_ENV_FALLBACK_BT_RE = re.compile(
    r"(\bprocess\.env(?:\.[A-Za-z0-9_]{1,80}|\[[^\]\n]{1,100}\])[ \t]{0,16}(?:\|\||\?\?)[ \t]{0,16})(`)((?:[^`\\\n]|\\[^\n])+)(`)"
)

# A-10 Layer 2: CLI flags, headers, inline RUN/command env vars, ODBC/query URLs, auth tuples, .netrc, .npmrc, kubeconfig
_CLI_CURL_USER_RE = re.compile(r"((?:^|[ \t])(?:-u|--user)[ \t]{1,8}['\"]?[^:\s'\"]+:)([^\s'\"]+)")
_CLI_PASS_FLAG_RE = re.compile(r"(?i)((?:^|[ \t])(?:--password|--passwd|--token|--api-key|--secret)(?:=|[ \t]{1,8})['\"]?)([^\s'\"]+)")
_CLI_DOCKER_LOGIN_RE = re.compile(r"(\bdocker[ \t]+login\b[^\n]{0,160}[ \t](?:-p[ \t]{1,8}|--password(?:=|[ \t]{1,8}))['\"]?)([^\s'\"]+)")
_CLI_HEADER_SECRET_RE = re.compile(
    r"(?i)((?:^|[ \t])(?:-H|--header)[ \t]{1,8}(['\"])(?:X-API-Key|Authorization|X-Auth-Token|Api-Key|X-Secret|Proxy-Authorization)[ \t]{0,8}:[ \t]{0,8})([^'\"\n]+)(\2)"
)
_CLI_INLINE_ENV_RE = re.compile(
    r"((?:^|[ \t])(?:(?:RUN|ENV|ARG|export)[ \t]{1,8})?[A-Z0-9_]{0,40}(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|PRIVATE_KEY|PASSPHRASE|CREDENTIALS)=)(['\"]?)([^\s'\"]+)"
)
_ODBC_SECRET_RE = re.compile(r"(?i)(;(?:Password|Pwd|AccountKey|SharedAccessKey)=)([^;\s'\"]+)")
_URL_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:password|passwd|pwd|token|api_key|apikey|access_token|secret|sig|SharedAccessKey)=)([^&\s'\"<>]+)"
)
_URL_SINGLE_TOKEN_AUTH_RE = re.compile(r"(https?://)([^:\s/@'\"]{12,})(@[A-Za-z0-9.-]+)")
_SLACK_WEBHOOK_RE = re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9_/-]{10,}")
_STRIPE_WHSEC_RE = re.compile(r"(?:(?<![A-Za-z])|(?<=\\[nrt]))whsec_[A-Za-z0-9_-]{12,}(?![A-Za-z0-9_-])")
_AUTH_TUPLE_DQ_RE = re.compile(
    r'(\bauth[ \t]{0,8}=[ \t]{0,8}[\(\[][ \t]{0,8}(?:"[^"\n]*"|\'[^\'\n]*\')[ \t]{0,8},[ \t]{0,8})(")((?:[^"\\\n]|\\[^\n])+)(")'
)
_AUTH_TUPLE_SQ_RE = re.compile(
    r"(\bauth[ \t]{0,8}=[ \t]{0,8}[\(\[][ \t]{0,8}(?:\"[^\"\n]*\"|'[^'\n]*')[ \t]{0,8},[ \t]{0,8})(')((?:[^'\\\n]|\\[^\n])+)(')"
)
_NETRC_PASS_RE = re.compile(r"(\bmachine\b[^\n]{1,120}\bpassword[ \t]{1,8})([^\s]+)")
_NPMRC_TOKEN_RE = re.compile(r"(?i)((?::|_)?_authToken[ \t]{0,8}=[ \t]{0,8}|:_auth[ \t]{0,8}=[ \t]{0,8})([^\s#]+)")
_KUBECONFIG_KEY_RE = re.compile(r"(?i)((?:client-key-data|client-certificate-data)[ \t]{0,8}:[ \t]{0,8})([^\s#]+)")


_SECRET_ENV_TAIL_WORDS: frozenset[str] = frozenset(
    {
        "SECRET",
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "PWD",
        "PASS",
        "PASSPHRASE",
        "CREDENTIALS",
        "CREDENTIAL",
        "APIKEY",
    }
)
_SECRET_KEY_COMPOUND_PREFIXES: frozenset[str] = frozenset(
    {
        "API",
        "SECRET",
        "PRIVATE",
        "ACCESS",
        "SIGNING",
        "ENCRYPTION",
        "MASTER",
        "AUTH",
        "CLIENT",
        "APP",
        "TOKEN",
        "SESSION",
        "WEBHOOK",
        "LLM",
        "OPENAI",
        "ANTHROPIC",
        "GEMINI",
        "GOOGLE",
        "GROQ",
        "AWS",
        "GCP",
        "AZURE",
        "STRIPE",
        "DB",
        "DATABASE",
        "SSH",
        "GPG",
        "PGP",
        "TLS",
        "SSL",
        "JWT",
        "HMAC",
        "TAVILY",
        "XAI",
        "COHERE",
        "MISTRAL",
        "HF",
        "HUGGINGFACE",
        "PINECONE",
        "SENDGRID",
    }
)


def is_secret_env_var_name(name: str) -> bool:
    """Word-boundary check (S-3 & R5-21): excludes non-secret names like MAX_TOKENS, REQUIRE_AUTH, CACHE_KEY."""
    parts = [p for p in re.split(r"[_-]+", name.strip().upper()) if p]
    if not parts:
        return False
    if parts[-1] in _SECRET_ENV_TAIL_WORDS:
        return True
    if parts[-1] == "KEY" and len(parts) >= 2 and parts[-2] in _SECRET_KEY_COMPOUND_PREFIXES:
        return True
    return False


_SNIPPET_ENV_LOOKUP_RE = re.compile(
    r"""(?:\b(?:os\.getenv|os\.environ\.get|os\.environ\.setdefault|Deno\.env\.get|env(?:\.str)?|config)\(\s*(?:key\s*=\s*)?(['"])([A-Za-z_][A-Za-z0-9_]*)\1"""
    r"""|\b(?:os|process|import\.meta|Bun)\.env(?:iron)?\??\[\s*(['"])([A-Za-z_][A-Za-z0-9_]*)\3\s*\]"""
    r"""|\b(?:process|import\.meta|Bun)\.env\??\.([A-Za-z_][A-Za-z0-9_]*)\b)"""
)
_SNIPPET_STRING_LIT_RE = re.compile(
    r"""("(?:[^"\\\n]|\\[^\n])*"|'(?:[^'\\\n]|\\[^\n])*'|`(?:[^`\\\n]|\\[^\n])*`)"""
)
_ENV_CONT_PREV_END_RE = re.compile(r"(?:\|\||\?\?|\bor|[(\?:+,])\s*$")
_ENV_CONT_NEXT_START_RE = re.compile(r"^\s*(?:\|\||\?\?|\bor\b|\belse\b|[?:.)+])")


def _line_has_secret_env_lookup(line: str) -> bool:
    for m in _SNIPPET_ENV_LOOKUP_RE.finditer(line):
        vname = m.group(2) or m.group(4) or m.group(5) or ""
        if vname and is_secret_env_var_name(vname):
            return True
    return False


def find_secret_env_continuation_lines(lines: list[str], *, max_lines: int = 10) -> set[int]:
    """R11-8: Return 0-indexed continuation lines (up to `max_lines`) following a line with a secret-named env lookup."""
    cont_lines: set[int] = set()
    n = len(lines)
    for idx, line in enumerate(lines):
        if not _line_has_secret_env_lookup(line):
            continue
        for step in range(1, max_lines + 1):
            nxt_idx = idx + step
            if nxt_idx >= n:
                break
            prev_clean = re.sub(r"(?://|#).*$", "", lines[nxt_idx - 1]).rstrip()
            next_ln = lines[nxt_idx]
            if _ENV_CONT_PREV_END_RE.search(prev_clean) or _ENV_CONT_NEXT_START_RE.match(next_ln):
                cont_lines.add(nxt_idx)
            else:
                break
    return cont_lines


def redact_all_string_literals(line: str) -> tuple[str, int]:
    """R11-8: Mask all non-empty string/template literals on a secret-env continuation line."""
    added = 0

    def _mask_lit(sm: re.Match[str]) -> str:
        nonlocal added
        tok = sm.group(0)
        q = tok[0]
        inner = tok[1:-1]
        if not inner or inner == REDACTED_TOKEN:
            return tok
        added += 1
        return f"{q}{REDACTED_TOKEN}{q}"

    return _SNIPPET_STRING_LIT_RE.sub(_mask_lit, line), added


def _redact_literals_on_secret_env_line(line: str) -> tuple[str, int]:
    """R9-14: On any line containing a secret-named env lookup, mask every other non-empty string literal."""
    protected_spans: list[tuple[int, int]] = []
    has_secret_env = False
    for m in _SNIPPET_ENV_LOOKUP_RE.finditer(line):
        if m.group(2) is not None:
            vname = m.group(2)
            if is_secret_env_var_name(vname):
                has_secret_env = True
                # Preserve the quoted env var name literal itself
                protected_spans.append((m.start(1), m.end(2) + 1))
        elif m.group(4) is not None:
            vname = m.group(4)
            if is_secret_env_var_name(vname):
                has_secret_env = True
                protected_spans.append((m.start(3), m.end(4) + 1))
        elif m.group(5) is not None:
            vname = m.group(5)
            if is_secret_env_var_name(vname):
                has_secret_env = True
    if not has_secret_env:
        return line, 0

    added = 0

    def _mask_other_lit(sm: re.Match[str]) -> str:
        nonlocal added
        s0, e0 = sm.start(0), sm.end(0)
        for ps, pe in protected_spans:
            if ps <= s0 and e0 <= pe:
                return sm.group(0)
        tok = sm.group(0)
        q = tok[0]
        inner = tok[1:-1]
        if not inner or inner == REDACTED_TOKEN:
            return tok
        added += 1
        return f"{q}{REDACTED_TOKEN}{q}"

    return _SNIPPET_STRING_LIT_RE.sub(_mask_other_lit, line), added


def redact_snippet_line(
    line: str,
    *,
    is_config_file: bool = False,
    is_tf_secret_default: bool = False,
) -> tuple[str, int]:
    """Two-layer snippet redaction (D13 / A-10 / R5-44 / R5-45): masks broadly without placeholder exemptions.

    Broad Layer 2 patterns mask any value assigned to a secret-like key name, env fallbacks, CLI flags,
    connection strings (including localhost), libpq DSNs, XML tags, multi-line .netrc, and TF secret defaults
    without emitting hardcoded-secret risk facts.
    """
    result, total = redact_text(line, skip_placeholders=False)
    if not result:
        return result, total

    if is_tf_secret_default:
        def _sub_tf_def(m: re.Match[str]) -> str:
            nonlocal total
            if _is_code_or_already_redacted(m.group(2)):
                return m.group(0)
            total += 1
            return f"{m.group(1)}{REDACTED_TOKEN}{m.group(3)}"
        result = _TF_VAR_DEFAULT_RE.sub(_sub_tf_def, result)

    def _sub_quoted_3(m: re.Match[str]) -> str:
        nonlocal total
        val = m.group(3)
        if _is_code_or_already_redacted(val, pattern_name="quoted_secret_assignment"):
            return m.group(0)
        total += 1
        return f"{m.group(1)}{m.group(2)}{REDACTED_TOKEN}{m.group(4)}"

    def _sub_group2_plain(m: re.Match[str]) -> str:
        nonlocal total
        val = m.group(2)
        if _is_code_or_already_redacted(val, pattern_name="env_secret_assignment"):
            return m.group(0)
        total += 1
        suffix = m.group(3) if m.lastindex and m.lastindex >= 3 else ""
        return f"{m.group(1)}{REDACTED_TOKEN}{suffix}"

    # 1. Slack webhook & Stripe whsec tokens
    for full_re in (_SLACK_WEBHOOK_RE, _STRIPE_WHSEC_RE):
        def _sub_full_l2(m: re.Match[str]) -> str:
            nonlocal total
            total += 1
            return REDACTED_TOKEN
        result = full_re.sub(_sub_full_l2, result)

    # 2. Env fallback literals (Python & JS/TS) + R9-14 blanket string-literal masking on secret-env lines
    for fb_re in (
        _ENV_FALLBACK_CALL_DQ_RE,
        _ENV_FALLBACK_CALL_SQ_RE,
        _ENV_FALLBACK_OR_DQ_RE,
        _ENV_FALLBACK_OR_SQ_RE,
        _JS_ENV_FALLBACK_DQ_RE,
        _JS_ENV_FALLBACK_SQ_RE,
        _JS_ENV_FALLBACK_BT_RE,
    ):
        result = fb_re.sub(_sub_quoted_3, result)
    result, env_lit_redactions = _redact_literals_on_secret_env_line(result)
    total += env_lit_redactions

    # 3. Quoted / typed / backtick / subscript / os.environ[...] / auth=(u, p) assignments
    for q_re in (
        _BROAD_SNIPPET_DQ_RE,
        _BROAD_SNIPPET_SQ_RE,
        _BROAD_SNIPPET_BT_RE,
        _BROAD_SNIPPET_ENVIRON_SET_DQ_RE,
        _BROAD_SNIPPET_ENVIRON_SET_SQ_RE,
        _AUTH_TUPLE_DQ_RE,
        _AUTH_TUPLE_SQ_RE,
    ):
        result = q_re.sub(_sub_quoted_3, result)

    # 4. CLI flags, headers, inline env vars, ODBC, libpq, XML, query strings, URL single-token auth, .netrc, .npmrc, kubeconfig
    def _sub_header(m: re.Match[str]) -> str:
        nonlocal total
        val = m.group(3)
        if _is_code_or_already_redacted(val, pattern_name="quoted_secret_assignment"):
            return m.group(0)
        total += 1
        return f"{m.group(1)}{REDACTED_TOKEN}{m.group(4)}"

    result = _CLI_HEADER_SECRET_RE.sub(_sub_header, result)

    def _sub_inline_env(m: re.Match[str]) -> str:
        nonlocal total
        val = m.group(3)
        if _is_code_or_already_redacted(val, pattern_name="env_secret_assignment"):
            return m.group(0)
        total += 1
        return f"{m.group(1)}{m.group(2)}{REDACTED_TOKEN}"

    result = _CLI_INLINE_ENV_RE.sub(_sub_inline_env, result)

    for g2_re in (
        _CLI_CURL_USER_RE,
        _CLI_DOCKER_LOGIN_RE,
        _CLI_PASS_FLAG_RE,
        _ODBC_SECRET_RE,
        _LIBPQ_DSN_SECRET_RE,
        _URL_QUERY_SECRET_RE,
        _URL_SINGLE_TOKEN_AUTH_RE,
        _NETRC_PASS_RE,
        _NETRC_MULTILINE_PASS_RE,
        _XML_SECRET_TAG_RE,
        _NPMRC_TOKEN_RE,
        _KUBECONFIG_KEY_RE,
        _BROAD_DOCKER_ENV_SPACE_RE,
    ):
        result = g2_re.sub(_sub_group2_plain, result)

    # 5. Unquoted config or key=val lines
    if is_config_file:
        def _sub_config_eol(m: re.Match[str]) -> str:
            nonlocal total
            val = m.group(2).strip()
            if _is_code_or_already_redacted(val, pattern_name="config_eol"):
                return m.group(0)
            total += 1
            return f"{m.group(1)}{REDACTED_TOKEN}"

        result = _BROAD_SNIPPET_CONFIG_EOL_RE.sub(_sub_config_eol, result)
    else:
        def _sub_broad_unquoted(m: re.Match[str]) -> str:
            nonlocal total
            val = m.group(2).strip()
            if _is_code_or_already_redacted(val, pattern_name="env_secret_assignment"):
                return m.group(0)
            if any(ch in val for ch in ("(", ")", "[", "]")) or re.match(r"^[a-z_][a-z0-9_]*\.[A-Za-z_]", val):
                return m.group(0)
            total += 1
            return f"{m.group(1)}{REDACTED_TOKEN}"

        result = _BROAD_SNIPPET_UNQUOTED_RE.sub(_sub_broad_unquoted, result)

    return result, total


_ATTACHED_TOKEN_PREFIX_RE = re.compile(
    r"^(?:sk-ant-|sk-proj-|sk-svcacct-|sk-live-|sk-test-|sk-or-v1-|sk-admin-|sk-None-|sk-lf-|sk-|"
    r"AIza|AKIA|ASIA|ABIA|ACCA|"
    r"github_pat_|gh[pousr]_|xox[baprs]-|(?:sk|rk)_(?:live|test)_|hf_|tvly-(?:dev-|prod-)?|"
    r"gsk_|xai-|SG\.|glpat-|npm_|GOCSPX-|dop_v1_)"
)


def _is_valid_provider_token(pattern_name: str, matched: str) -> bool:
    """R7-22 & R7-28: Linear Python-side validation for provider tokens (eliminates quadratic sk- lookahead and placeholder/CSS FPs)."""
    body_core = _ATTACHED_TOKEN_PREFIX_RE.sub("", matched, count=1)
    if pattern_name != "pem_private_key_header" and body_core and len(set(body_core)) <= 1:
        return False
    if pattern_name == "openai_api_key":
        body = matched[3:] if matched.startswith("sk-") else matched
        return len(body) >= 20 and any(ch.isdigit() for ch in body)
    return True


def _is_false_attached_token(pattern_name: str, text: str, start: int, matched: str) -> bool:
    """Reject prose/identifier substrings when a token prefix is directly attached to alnum/_/- on the left.

    When directly preceded by a word boundary (or \\n/\\r/\\t escape), preserve standard matching.
    When attached to [A-Za-z0-9_-], require high-entropy body shape (mixed-case+digit or >=32 hex chars).
    """
    if pattern_name in ("pem_private_key_header", "slack_webhook_url", "jwt_literal"):
        return False
    if start <= 0:
        return False
    if start >= 2 and text[start - 2] == "\\" and text[start - 1] in ("n", "r", "t"):
        return False
    prev = text[start - 1]
    if not (prev.isalnum() or prev in ("_", "-")):
        return False
    body = _ATTACHED_TOKEN_PREFIX_RE.sub("", matched, count=1)
    if pattern_name == "slack_token":
        return not any(ch.isdigit() for ch in body)
    if pattern_name == "aws_access_key_id":
        return not (any(ch.isdigit() for ch in body) and any("A" <= ch <= "Z" for ch in body))
    if pattern_name == "digitalocean_token":
        return not (any(ch.isdigit() for ch in body) and any("a" <= ch <= "f" for ch in body))
    if pattern_name == "openai_api_key":
        if matched.startswith(("sk-or-v1-", "sk-lf-")) and any(ch.isdigit() for ch in body):
            return False
        if re.fullmatch(r"[0-9a-f]{32,}", body):
            return False
        has_d = any(ch.isdigit() for ch in body)
        has_u = any("A" <= ch <= "Z" for ch in body)
        has_l = any("a" <= ch <= "z" for ch in body)
        return not (has_d and has_u and has_l)
    has_digit = any(ch.isdigit() for ch in body)
    has_upper = any("A" <= ch <= "Z" for ch in body)
    has_lower = any("a" <= ch <= "z" for ch in body)
    if pattern_name in ("github_token", "gitlab_pat", "npm_token", "groq_api_key", "xai_api_key", "tavily_api_key", "stripe_key", "google_oauth_client_secret", "google_api_key", "sendgrid_api_key", "anthropic_api_key", "huggingface_token"):
        return not (has_digit or (has_upper and has_lower))
    return not (has_digit and has_upper and has_lower)


def redact_path_for_output(rel_path: str) -> str:
    """Redact high-confidence secret-shaped tokens embedded in file or directory paths."""
    if not rel_path:
        return rel_path
    redacted, _ = redact_text(rel_path, skip_placeholders=False, high_confidence_only=True)
    return redacted


def redact_text(
    text: str,
    *,
    skip_placeholders: bool = True,
    high_confidence_only: bool = False,
    allow_semver_exemption: bool = False,
) -> tuple[str, int]:
    """Replace all recognized secrets in `text` with `****REDACTED****`.

    Returns:
        (redacted_text, redaction_count)
    """
    if not text:
        return text, 0

    total_redactions = 0
    result = text

    # R7-29: Linear Python parser for connection-string passwords before quoted-assignment regexes
    if not high_confidence_only:
        conn_spans = _find_connection_string_password_spans(result, skip_placeholders=skip_placeholders)
        if conn_spans:
            out_parts: list[str] = []
            cursor = 0
            for s_idx, e_idx, _ in conn_spans:
                if s_idx < cursor:
                    continue
                out_parts.append(result[cursor:s_idx])
                out_parts.append(REDACTED_TOKEN)
                cursor = e_idx
                total_redactions += 1
            out_parts.append(result[cursor:])
            result = "".join(out_parts)

    for pattern in _PATTERNS:
        if high_confidence_only and pattern.name not in _HIGH_CONFIDENCE_PATTERNS:
            continue
        if pattern.mode == "replace_full":
            def _sub_full(m: re.Match[str], pname: str = pattern.name) -> str:
                nonlocal total_redactions
                if m.group(0) == REDACTED_TOKEN:
                    return m.group(0)
                if not _is_valid_provider_token(pname, m.group(0)):
                    return m.group(0)
                if _is_false_attached_token(pname, m.string, m.start(0), m.group(0)):
                    return m.group(0)
                total_redactions += 1
                return REDACTED_TOKEN

            result = pattern.regex.sub(_sub_full, result)

        elif pattern.mode == "replace_group2":
            def _sub_group2(m: re.Match[str], pname: str = pattern.name) -> str:
                nonlocal total_redactions
                if pname == "bearer_token" and m.group(1) is None and m.lastindex and m.lastindex >= 4:
                    prefix_s, secret_val, suffix = m.group(3), m.group(4), ""
                else:
                    prefix_s = m.group(1)
                    secret_val = m.group(2)
                    suffix = m.group(3) if m.lastindex and m.lastindex >= 3 else ""
                if pname == "env_secret_assignment" and skip_placeholders:
                    if _is_placeholder_value_for_key(
                        prefix_s, secret_val, pname, allow_semver_exemption=allow_semver_exemption
                    ):
                        return m.group(0)
                elif skip_placeholders:
                    if _is_placeholder(secret_val, pattern_name=pname):
                        return m.group(0)
                else:
                    if _is_code_or_already_redacted(secret_val, pattern_name=pname):
                        return m.group(0)
                total_redactions += 1
                return f"{prefix_s}{REDACTED_TOKEN}{suffix}"

            result = pattern.regex.sub(_sub_group2, result)

        elif pattern.mode == "replace_assignment":
            def _sub_assign(m: re.Match[str], pname: str = pattern.name) -> str:
                nonlocal total_redactions
                secret_val = m.group(3)
                if skip_placeholders:
                    if _is_placeholder_value_for_key(
                        m.group(1), secret_val, pname, allow_semver_exemption=allow_semver_exemption
                    ):
                        return m.group(0)
                else:
                    if _is_code_or_already_redacted(secret_val, pattern_name=pname):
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
    allow_semver_exemption: bool = False,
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
    if not high_confidence_only:
        for _, _, pw_val in _find_connection_string_password_spans(text, skip_placeholders=True):
            matches.append(("connection_string_password", pw_val))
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
                if pattern.name == "pem_private_key_header":
                    # Do not flag a lone BEGIN header (e.g. pem.startswith("-----BEGIN PRIVATE KEY-----"))
                    continue
                if not _is_valid_provider_token(pattern.name, val):
                    continue
                if _is_false_attached_token(pattern.name, text, m.start(0), val):
                    continue
                if pattern.name in ("openai_api_key", "anthropic_api_key") and _is_placeholder(val, pattern_name=pattern.name):
                    continue
                if pattern.name == "aws_access_key_id" and _inside_presigned(m.start(0), m.end(0)):
                    continue
                matches.append((pattern.name, val))
            elif pattern.mode == "replace_group2":
                if pattern.name == "bearer_token" and m.group(1) is None and m.lastindex and m.lastindex >= 4:
                    prefix_s, val = m.group(3), m.group(4)
                else:
                    prefix_s, val = m.group(1), m.group(2)
                if pattern.name == "env_secret_assignment":
                    if _is_placeholder_value_for_key(
                        prefix_s, val, pattern.name, allow_semver_exemption=allow_semver_exemption
                    ):
                        continue
                elif _is_placeholder(val, pattern_name=pattern.name):
                    continue
                matches.append((pattern.name, val))
            elif pattern.mode == "replace_assignment":
                val = m.group(3)
                if _is_placeholder_value_for_key(
                    m.group(1), val, pattern.name, allow_semver_exemption=allow_semver_exemption
                ):
                    continue
                matches.append((pattern.name, val))
    return matches
