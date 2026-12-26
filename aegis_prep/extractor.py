"""Deterministic static fact extractor for local Git repositories.

Local-only, snippet-free by default: operates 100% locally on disk, produces structured AST/IaC/manifest
facts with SHA-256 file hashes and line numbers, and masks known secret patterns in optional snippets.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import stat
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from aegis_prep import __version__
from aegis_prep.models import Fact, ScanResult, Subprocessor
from aegis_prep.redactor import (
    REDACTED_TOKEN,
    detect_high_confidence_secret_matches,
    detect_secret_matches,
    extract_secret_matches,
    redact_snippet_line,
    redact_text,
)

EXCLUDED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        "dist",
        "build",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        ".terraform",
        ".next",
        "coverage",
        ".egg-info",
    }
)

# Non-production directories and file patterns excluded from positive compliance verification
# (to prevent test fixtures, examples, benchmarks, or docs from earning false PATTERN_FOUND verdicts).
NON_PRODUCTION_DIRS: frozenset[str] = frozenset(
    {
        "tests",
        "test",
        "__tests__",
        "integration_tests",
        "e2e",
        "examples",
        "example",
        "samples",
        "sample",
        "docs",
        "doc",
        "evals",
        "eval",
        "benchmarks",
        "benchmark",
        "mocks",
        "mock",
        "stubs",
        "snapshots",
        "fixtures",
        "fixture",
        ".agents",
    }
)

_NON_PROD_FILE_RE = re.compile(
    r"(?:^test_.*\.py$|_test\.py$|^conftest\.py$|\.(?:test|spec)\.(?:ts|tsx|js|jsx|mjs|cjs)$|\.(?:md|mdx|rst)$)",
    re.IGNORECASE,
)


def _is_non_production_path(rel_path: str) -> bool:
    """Return True if `rel_path` belongs to tests, examples, docs, benchmarks, or fixtures."""
    parts = [p.lower() for p in rel_path.split("/") if p]
    if not parts:
        return False
    # Check directory segments (all except basename)
    for seg in parts[:-1]:
        if seg in NON_PRODUCTION_DIRS:
            return True
    basename = parts[-1]
    return bool(_NON_PROD_FILE_RE.search(basename))

MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB guard

# Known third-party subprocessor package catalog (normalized lowercase package prefix/name)
SUBPROCESSOR_CATALOG: dict[str, tuple[str, str, str]] = {
    "openai": ("OpenAI", "AI / LLM Provider", "LLM inference API SDK"),
    "anthropic": ("Anthropic", "AI / LLM Provider", "Claude LLM inference API SDK"),
    "@anthropic-ai/sdk": ("Anthropic", "AI / LLM Provider", "Claude TypeScript/JS SDK"),
    "google-genai": ("Google Cloud / Gemini", "AI / LLM Provider", "Google GenAI / Vertex AI SDK"),
    "@google/genai": ("Google Cloud / Gemini", "AI / LLM Provider", "Google GenAI JS SDK"),
    "google-cloud-aiplatform": ("Google Cloud Vertex AI", "AI / Cloud Platform", "Enterprise Vertex AI SDK"),
    "vertexai": ("Google Cloud Vertex AI", "AI / Cloud Platform", "Enterprise Vertex AI SDK"),
    "boto3": ("Amazon Web Services (AWS)", "Cloud Infrastructure / Bedrock", "AWS SDK (S3/KMS/Bedrock/IAM)"),
    "botocore": ("Amazon Web Services (AWS)", "Cloud Infrastructure", "AWS core SDK"),
    "@aws-sdk/client-bedrock-runtime": ("Amazon Web Services (AWS)", "AI / Cloud Platform", "AWS Bedrock runtime SDK"),
    "@aws-sdk/client-s3": ("Amazon Web Services (AWS)", "Cloud Infrastructure", "AWS S3 SDK"),
    "azure-ai-inference": ("Microsoft Azure", "AI / Cloud Platform", "Azure AI inference SDK"),
    "cohere": ("Cohere", "AI / LLM Provider", "Cohere LLM SDK"),
    "mistralai": ("Mistral AI", "AI / LLM Provider", "Mistral LLM SDK"),
    "psycopg2": ("PostgreSQL", "Database Driver", "PostgreSQL database adapter"),
    "psycopg2-binary": ("PostgreSQL", "Database Driver", "PostgreSQL database adapter"),
    "psycopg": ("PostgreSQL", "Database Driver", "PostgreSQL database adapter"),
    "asyncpg": ("PostgreSQL", "Database Driver", "Async PostgreSQL database adapter"),
    "pymongo": ("MongoDB", "Database", "MongoDB database driver"),
    "redis": ("Redis", "Cache / Data Store", "Redis client"),
    "pinecone": ("Pinecone", "Vector Database", "Managed vector database SDK"),
    "pinecone-client": ("Pinecone", "Vector Database", "Managed vector database SDK"),
    "qdrant-client": ("Qdrant", "Vector Database", "Vector database client"),
    "weaviate-client": ("Weaviate", "Vector Database", "Vector database client"),
    "supabase": ("Supabase", "Database & Auth", "Supabase client SDK"),
    "@supabase/supabase-js": ("Supabase", "Database & Auth", "Supabase JS SDK"),
    "stripe": ("Stripe", "Payments", "Stripe billing & payments SDK"),
    "sentry-sdk": ("Sentry", "Observability / Error Tracking", "Application error telemetry"),
    "@sentry/node": ("Sentry", "Observability / Error Tracking", "Node.js error telemetry"),
    "@sentry/nextjs": ("Sentry", "Observability / Error Tracking", "Next.js error telemetry"),
    "ddtrace": ("Datadog", "Observability / APM", "Datadog APM tracing"),
    "datadog": ("Datadog", "Observability / Monitoring", "Datadog monitoring SDK"),
    "auth0-python": ("Auth0 / Okta", "Identity Provider", "Authentication SDK"),
    "clerk-backend-api": ("Clerk", "Identity Provider", "Authentication & user management"),
    "sendgrid": ("Twilio SendGrid", "Transactional Email", "Email delivery API"),
    "resend": ("Resend", "Transactional Email", "Email delivery API"),
    "@vercel/analytics": ("Vercel", "Hosting & Web Analytics", "Frontend telemetry"),
    "posthog": ("PostHog", "Product Analytics", "Product analytics SDK"),
    "langsmith": ("LangChain / LangSmith", "AI Observability", "LLM tracing & evaluation"),
    "langchain-openai": ("OpenAI", "AI / LLM Provider", "LangChain OpenAI LLM integration"),
    "langchain-anthropic": ("Anthropic", "AI / LLM Provider", "LangChain Anthropic Claude integration"),
    "langchain-google-genai": ("Google Cloud / Gemini", "AI / LLM Provider", "LangChain Google Gemini integration"),
    "langchain-google-vertexai": ("Google Cloud Vertex AI", "AI / Cloud Platform", "LangChain Vertex AI integration"),
    "langchain-aws": ("Amazon Web Services (AWS)", "AI / Cloud Platform", "LangChain AWS Bedrock integration"),
    "langchain-cohere": ("Cohere", "AI / LLM Provider", "LangChain Cohere integration"),
    "langchain-mistralai": ("Mistral AI", "AI / LLM Provider", "LangChain Mistral AI integration"),
    "litellm": ("LiteLLM", "AI Gateway / LLM Router", "Multi-provider LLM proxy & router SDK"),
    "groq": ("Groq", "AI / LLM Provider", "Groq LLM inference SDK"),
    "tavily-python": ("Tavily", "AI Search / RAG Provider", "Tavily web search API SDK"),
    "chromadb": ("Chroma", "Vector Database", "Chroma vector store client"),
    "@azure/openai": ("Microsoft Azure", "AI / Cloud Platform", "Azure OpenAI TypeScript/JS SDK"),
    "mcp": ("Model Context Protocol SDK", "Agent Framework", "MCP server/client protocol library"),
    "@modelcontextprotocol/sdk": ("Model Context Protocol SDK", "Agent Framework", "MCP TypeScript SDK"),
    "@modelcontextprotocol/server": ("Model Context Protocol SDK", "Agent Framework", "MCP TypeScript Server SDK"),
    "@modelcontextprotocol/node": ("Model Context Protocol SDK", "Agent Framework", "MCP Node.js runtime SDK"),
    "@modelcontextprotocol/client": ("Model Context Protocol SDK", "Agent Framework", "MCP TypeScript Client SDK"),
}

# Python top-level / submodule import names -> acceptable manifest package names in SUBPROCESSOR_CATALOG (B-3)
_PY_IMPORT_TO_CATALOG_PKGS: dict[str, tuple[str, ...]] = {
    "openai": ("openai", "langchain-openai"),
    "anthropic": ("anthropic", "langchain-anthropic"),
    "google.genai": ("google-genai", "langchain-google-genai"),
    "vertexai": ("vertexai", "google-cloud-aiplatform", "langchain-google-vertexai"),
    "boto3": ("boto3", "langchain-aws"),
    "botocore": ("botocore", "boto3"),
    "azure.ai.inference": ("azure-ai-inference",),
    "cohere": ("cohere", "langchain-cohere"),
    "mistralai": ("mistralai", "langchain-mistralai"),
    "psycopg2": ("psycopg2", "psycopg2-binary"),
    "psycopg": ("psycopg",),
    "asyncpg": ("asyncpg",),
    "pymongo": ("pymongo",),
    "redis": ("redis",),
    "pinecone": ("pinecone", "pinecone-client"),
    "qdrant_client": ("qdrant-client",),
    "weaviate": ("weaviate-client",),
    "supabase": ("supabase",),
    "stripe": ("stripe",),
    "sentry_sdk": ("sentry-sdk",),
    "ddtrace": ("ddtrace",),
    "datadog": ("datadog",),
    "sendgrid": ("sendgrid",),
    "resend": ("resend",),
    "posthog": ("posthog",),
    "langsmith": ("langsmith",),
    "langchain_openai": ("langchain-openai",),
    "langchain_anthropic": ("langchain-anthropic",),
    "langchain_google_genai": ("langchain-google-genai",),
    "langchain_google_vertexai": ("langchain-google-vertexai",),
    "langchain_aws": ("langchain-aws",),
    "langchain_cohere": ("langchain-cohere",),
    "langchain_mistralai": ("langchain-mistralai",),
    "litellm": ("litellm",),
    "groq": ("groq",),
    "tavily": ("tavily-python",),
    "chromadb": ("chromadb",),
    "mcp": ("mcp",),
}

# Commercial LLM API hostnames that block AP-02 when referenced directly via HTTP (B-3)
_DIRECT_LLM_API_HOSTS: tuple[str, ...] = (
    "api.openai.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "api.mistral.ai",
    "api.cohere.com",
    "api.cohere.ai",
    "api.groq.com",
    "api.x.ai",
    "openrouter.ai",
    "api.together.xyz",
    "api.deepseek.com",
)
_DIRECT_LLM_HOST_RE = re.compile(
    r"(?:^|://|[/@])("
    + "|".join(re.escape(h) for h in _DIRECT_LLM_API_HOSTS)
    + r")(?:$|[:/?#])",
    re.IGNORECASE,
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


_HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$")


def _read_text_bounded(path: Path, max_bytes: int = 1024) -> str | None:
    try:
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            return None
        with path.open("rb") as fh:
            return fh.read(max_bytes).decode("utf-8", errors="replace")
    except OSError:
        return None


def _resolve_git_dir_metadata_no_exec(git_dir: Path) -> tuple[str, str]:
    """Read HEAD / loose ref / packed-refs directly as plain text without spawning git."""
    head_raw = _read_text_bounded(git_dir / "HEAD", max_bytes=1024)
    if not head_raw:
        return "UNTRACKED_NO_GIT", "N/A"
    head_line = head_raw.splitlines()[0].strip() if head_raw.splitlines() else ""
    if not head_line:
        return "UNTRACKED_NO_GIT", "N/A"

    if head_line.startswith("ref:"):
        ref_name = head_line[4:].strip()
        if not ref_name or ".." in Path(ref_name).parts or ref_name.startswith("/"):
            return "UNTRACKED_NO_GIT", "N/A"
        branch = ref_name[len("refs/heads/") :] if ref_name.startswith("refs/heads/") else ref_name

        # 1. Try loose ref inside .git/
        ref_path = (git_dir / ref_name).resolve()
        try:
            ref_path.relative_to(git_dir.resolve())
        except ValueError:
            return "UNTRACKED_NO_GIT", "N/A"
        loose_val = _read_text_bounded(ref_path, max_bytes=1024)
        if loose_val:
            cand = loose_val.splitlines()[0].strip() if loose_val.splitlines() else ""
            if _HEX_SHA_RE.match(cand):
                return cand, branch

        # 2. Fall back to .git/packed-refs
        packed_path = git_dir / "packed-refs"
        try:
            pst = os.lstat(packed_path)
            if not stat.S_ISLNK(pst.st_mode) and stat.S_ISREG(pst.st_mode) and pst.st_size <= MAX_FILE_BYTES:
                for pline in packed_path.read_text(encoding="utf-8", errors="replace").splitlines():
                    stripped = pline.strip()
                    if not stripped or stripped.startswith(("#", "^")):
                        continue
                    parts = stripped.split(None, 1)
                    if len(parts) == 2 and parts[1].strip() == ref_name and _HEX_SHA_RE.match(parts[0]):
                        return parts[0], branch
        except OSError:
            pass
        return "UNTRACKED_NO_GIT", branch

    if _HEX_SHA_RE.match(head_line):
        return head_line, "HEAD"
    return "UNTRACKED_NO_GIT", "N/A"


def _run_safe_git(repo_path: Path, args: list[str]) -> subprocess.CompletedProcess[bytes] | None:
    """Invoke git with hardened config flags and non-interactive env (ONLY used when --trust-git is set)."""
    env = dict(os.environ)
    env["GIT_OPTIONAL_LOCKS"] = "0"
    env["GIT_TERMINAL_PROMPT"] = "0"
    cmd = [
        "git",
        "-c",
        "core.fsmonitor=false",
        "-c",
        f"core.hooksPath={os.devnull}",
        "-c",
        "core.untrackedCache=false",
        "--no-optional-locks",
        "-C",
        str(repo_path),
        *args,
    ]
    try:
        return subprocess.run(cmd, capture_output=True, timeout=5, check=False, env=env)
    except (OSError, subprocess.SubprocessError):
        return None


def _get_git_metadata(repo_path: Path, *, trust_git: bool = False) -> tuple[str, str, bool | None]:
    """Return (commit_hash, branch_name, git_dirty) for repo_path.

    By default (`trust_git=False`), NEVER invokes the git binary — reads `.git/HEAD`,
    `.git/refs/...`, and `.git/packed-refs` as plain text only.
    """
    root = repo_path.resolve()
    git_entry = root / ".git"
    try:
        gst = os.lstat(git_entry)
    except OSError:
        gst = None

    if gst is not None:
        if stat.S_ISLNK(gst.st_mode) or stat.S_ISREG(gst.st_mode):
            # Worktree / submodule gitdir pointer or symlink: do NOT follow
            return "GITDIR_POINTER_NOT_FOLLOWED", "N/A", None
        if stat.S_ISDIR(gst.st_mode):
            commit, branch = _resolve_git_dir_metadata_no_exec(git_entry)
            git_dirty: bool | None = None
            if trust_git:
                st = _run_safe_git(root, ["status", "--porcelain"])
                if st is not None and st.returncode == 0:
                    git_dirty = bool(st.stdout.decode("utf-8", errors="replace").strip())
            return commit, branch, git_dirty

    # Walk parent directories checking only for existence of `.git` (no subprocess)
    for parent in root.parents:
        try:
            os.lstat(parent / ".git")
            return "SUBDIRECTORY_SNAPSHOT", "N/A", None
        except OSError:
            continue

    return "UNTRACKED_NO_GIT", "N/A", None


def _is_probably_binary(raw: bytes) -> bool:
    if b"\x00" in raw[:8192]:
        return True
    return False


def _extract_snippet(
    lines: list[str],
    line_start: int,
    line_end: int,
    context: int = 2,
    *,
    explicit_secrets: list[str] | None = None,
) -> tuple[str, int]:
    """Extract a 1-indexed line range with small context window, redacting raw lines BEFORE numbering."""
    idx_start = max(0, line_start - 1 - context)
    idx_end = min(len(lines), line_end + context)
    slice_lines = list(lines[idx_start:idx_end])

    # First redact line-by-line on raw unprefixed lines using two-layer snippet redaction (D13)
    # so ^-anchored (.env) patterns and broad secret-key context-line patterns match reliably.
    redacted_lines: list[str] = []
    total_redactions = 0
    for raw_line in slice_lines:
        clean_line, cnt = redact_snippet_line(raw_line)
        total_redactions += cnt
        if explicit_secrets:
            for secret_val in explicit_secrets:
                if secret_val and secret_val != REDACTED_TOKEN and secret_val in clean_line:
                    occurrences = clean_line.count(secret_val)
                    clean_line = clean_line.replace(secret_val, REDACTED_TOKEN)
                    total_redactions += occurrences
        redacted_lines.append(clean_line)

    # Also catch multi-line spans across the already line-redacted text before numbering
    joined_raw = "\n".join(redacted_lines)
    joined_clean, multi_cnt = redact_text(joined_raw)
    total_redactions += multi_cnt
    final_lines = joined_clean.splitlines() if joined_clean else []
    numbered = [f"{idx_start + i + 1:>4} | {ln}" for i, ln in enumerate(final_lines)]
    return "\n".join(numbered), total_redactions


class _FactCollector:
    """Builds uniquely numbered, redacted Fact records."""

    def __init__(self) -> None:
        self.facts: list[Fact] = []
        self._counters: dict[str, int] = {}
        self.total_redactions: int = 0

    def add(
        self,
        *,
        domain: str,
        prefix: str,
        control_tags: list[str],
        summary: str,
        signal: str,
        file_path: str,
        line_start: int,
        line_end: int,
        file_sha256: str,
        lines: list[str],
        metadata: dict[str, Any] | None = None,
        context: int = 2,
        explicit_secrets: list[str] | None = None,
        require_redaction: bool = False,
        snippet_override: str | None = None,
    ) -> Fact:
        self._counters[prefix] = self._counters.get(prefix, 0) + 1
        fact_id = f"FACT-{prefix}-{self._counters[prefix]:03d}"
        safe_summary, summary_redactions = redact_text(summary)
        if snippet_override is not None:
            redacted_snippet = snippet_override
            snippet_redactions = 1 if require_redaction else 0
        else:
            redacted_snippet, snippet_redactions = _extract_snippet(
                lines,
                line_start,
                line_end,
                context=context,
                explicit_secrets=explicit_secrets,
            )
        redactions = summary_redactions + snippet_redactions
        if require_redaction and redactions == 0:
            raise RuntimeError(
                f"Secret redaction invariant failed for {fact_id} at {file_path}:{line_start} (redactions_applied == 0)"
            )
        self.total_redactions += redactions
        fact = Fact(
            fact_id=fact_id,
            domain=domain,
            control_tags=sorted(set(control_tags)),
            summary=safe_summary,
            signal=signal,
            file_path=file_path,
            line_start=line_start,
            line_end=line_end,
            file_sha256=file_sha256,
            snippet_sha256=_sha256_text(redacted_snippet),
            redacted_snippet=redacted_snippet,
            redactions_applied=redactions,
            metadata=metadata or {},
        )
        self.facts.append(fact)
        return fact


class _RiskOnlyCollector:
    """Collector wrapper for non-production or untracked paths: suppresses positive/info facts while keeping risks."""

    def __init__(self, inner: _FactCollector, *, non_production: bool = True, untracked: bool = False) -> None:
        self._inner = inner
        self._non_production = non_production
        self._untracked = untracked

    def add(self, **kwargs: Any) -> Fact | None:
        if kwargs.get("signal") != "risk":
            return None
        meta = dict(kwargs.get("metadata") or {})
        if self._non_production:
            meta["non_production"] = True
        if self._untracked:
            meta["untracked"] = True
        kwargs["metadata"] = meta
        summary = str(kwargs.get("summary", ""))
        if self._untracked and not summary.startswith("[Untracked] "):
            kwargs["summary"] = f"[Untracked] {summary}"
        elif self._non_production and not summary.startswith("[Non-production] "):
            kwargs["summary"] = f"[Non-production] {summary}"
        return self._inner.add(**kwargs)


def _get_call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _get_call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _resolve_alias(name: str, alias_map: dict[str, str]) -> str:
    """Resolve an identifier or dotted name through Python import/dynamic-import aliases."""
    if not name:
        return ""
    if name in alias_map:
        return alias_map[name]
    if "." in name:
        head, rest = name.split(".", 1)
        if head in alias_map:
            return f"{alias_map[head]}.{rest}"
    return name


_OS_EXEC_SPAWN_FUNCS = frozenset(
    {
        "os.execl",
        "os.execle",
        "os.execlp",
        "os.execlpe",
        "os.execv",
        "os.execve",
        "os.execvp",
        "os.execvpe",
        "os.spawnl",
        "os.spawnle",
        "os.spawnlp",
        "os.spawnlpe",
        "os.spawnv",
        "os.spawnve",
        "os.spawnvp",
        "os.spawnvpe",
    }
)

_SAFE_YAML_LOADERS = frozenset(
    {
        "SafeLoader",
        "CSafeLoader",
        "BaseLoader",
        "CBaseLoader",
        "yaml.SafeLoader",
        "yaml.CSafeLoader",
        "yaml.BaseLoader",
        "yaml.CBaseLoader",
        "ruamel.yaml.SafeLoader",
    }
)

_DYNAMIC_DANGEROUS_MODULES = frozenset({"os", "subprocess", "pickle", "asyncio"})
_DYNAMIC_DANGEROUS_ATTRS = frozenset(
    {
        "system",
        "popen",
        "run",
        "Popen",
        "call",
        "check_output",
        "check_call",
        "create_subprocess_shell",
        "loads",
        "load",
        "execl",
        "execle",
        "execlp",
        "execlpe",
        "execv",
        "execve",
        "execvp",
        "execvpe",
        "spawnl",
        "spawnle",
        "spawnlp",
        "spawnlpe",
        "spawnv",
        "spawnve",
        "spawnvp",
        "spawnvpe",
    }
)


_SHELL_EXECUTABLES = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "dash",
        "ksh",
        "csh",
        "cmd",
        "cmd.exe",
        "powershell",
        "powershell.exe",
        "pwsh",
    }
)
_SHELL_EXEC_FLAGS = frozenset({"-c", "/c", "-lc", "-command"})

_STAR_IMPORT_BINDINGS: dict[str, tuple[str, ...]] = {
    "os": ("system", "popen", *(fn.split(".", 1)[1] for fn in _OS_EXEC_SPAWN_FUNCS)),
    "subprocess": ("run", "Popen", "call", "check_output", "check_call", "getoutput", "getstatusoutput"),
    "builtins": ("eval", "exec", "compile", "__import__"),
}


def _literal_bool(node: ast.AST | None) -> bool | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, bool):
        return node.value
    return None


def _is_non_empty_py_schema(node: ast.AST | None) -> bool:
    """Return True if a Python AST node represents a non-empty MCP inputSchema (rejecting {} / dict() / None)."""
    if node is None:
        return False
    if isinstance(node, ast.Constant) and node.value is None:
        return False
    if isinstance(node, ast.Dict):
        return len(node.keys) > 0
    if isinstance(node, ast.Call):
        cname = _get_call_name(node.func)
        if cname == "dict" and not node.args and not node.keywords:
            return False
    return True


def _has_non_empty_js_input_schema(window: str) -> bool:
    """Return True if a JS/TS window defines a non-empty inputSchema (rejecting {}, z.object({}), null, undefined)."""
    m = re.search(r"\binputSchema\s*:\s*", window)
    if not m:
        return False
    rest = window[m.end() :].lstrip()
    if not rest:
        return False
    if re.match(r"^\{\s*\}", rest):
        return False
    if re.match(r"^z\.object\(\s*\{\s*\}\s*\)", rest):
        return False
    if re.match(r"^(?:null|undefined)\b", rest):
        return False
    return True


def _literal_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _analyze_python_file(
    rel_path: str,
    content: str,
    lines: list[str],
    file_sha256: str,
    collector: _FactCollector | _RiskOnlyCollector,
    *,
    imported_sdks: dict[str, tuple[tuple[str, ...], str, int, str, list[str]]] | None = None,
) -> dict[str, int]:
    """Deterministic Python AST analyzer for LLM SDKs, MCP tools, dangerous exec, and auth."""
    counters = {"dangerous_exec": 0, "env_secret_reads": 0, "parse_failed": 0, "exec_incomplete": 0}
    try:
        tree = ast.parse(content, filename=rel_path)
    except SyntaxError:
        counters["parse_failed"] = 1
        return counters

    imported_modules: set[str] = set()
    alias_map: dict[str, str] = {}
    star_imported_exec_modules: set[str] = set()

    def _record_py_sdk_import(mod_name: str, ln_no: int) -> None:
        if imported_sdks is None:
            return
        candidates = [mod_name]
        if "." in mod_name:
            parts = mod_name.split(".")
            candidates.append(".".join(parts[:2]))
            candidates.append(parts[0])
        for cand in candidates:
            if cand in _PY_IMPORT_TO_CATALOG_PKGS and cand not in imported_sdks:
                imported_sdks[cand] = (_PY_IMPORT_TO_CATALOG_PKGS[cand], rel_path, ln_no, file_sha256, lines)
                break

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            ln_no = getattr(node, "lineno", 1)
            for alias in node.names:
                imported_modules.add(alias.name.split(".")[0])
                imported_modules.add(alias.name)
                _record_py_sdk_import(alias.name, ln_no)
                if alias.asname:
                    alias_map[alias.asname] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            ln_no = getattr(node, "lineno", 1)
            imported_modules.add(node.module.split(".")[0])
            imported_modules.add(node.module)
            _record_py_sdk_import(node.module, ln_no)
            for alias in node.names:
                if alias.name == "*":
                    if node.module in _STAR_IMPORT_BINDINGS:
                        star_imported_exec_modules.add(node.module)
                        for fn_name in _STAR_IMPORT_BINDINGS[node.module]:
                            alias_map[fn_name] = f"{node.module}.{fn_name}"
                    continue
                _record_py_sdk_import(f"{node.module}.{alias.name}", ln_no)
                bound = alias.asname or alias.name
                alias_map[bound] = f"{node.module}.{alias.name}"

    # Two-pass simple assignment alias resolution (e.g., sp = subprocess, e = eval, fn = getattr(os, 'system'))
    assign_nodes = [
        n
        for n in sorted(
            (x for x in ast.walk(tree) if isinstance(x, (ast.Assign, ast.AnnAssign)) and hasattr(x, "lineno")),
            key=lambda x: (getattr(x, "lineno", 0), getattr(x, "col_offset", 0)),
        )
    ]
    for _ in range(2):
        for n in assign_nodes:
            val = n.value
            if val is None:
                continue
            targets = n.targets if isinstance(n, ast.Assign) else [n.target]
            target_names = [t.id for t in targets if isinstance(t, ast.Name)]
            if not target_names:
                continue
            resolved_rhs = ""
            if isinstance(val, (ast.Name, ast.Attribute)):
                raw_rhs = _get_call_name(val)
                if raw_rhs:
                    resolved_rhs = _resolve_alias(raw_rhs, alias_map)
            elif isinstance(val, ast.Call):
                dyn_call = _resolve_alias(_get_call_name(val.func), alias_map)
                if dyn_call in ("__import__", "importlib.import_module") and val.args:
                    mod_lit = _literal_str(val.args[0])
                    if mod_lit:
                        resolved_rhs = mod_lit
                elif dyn_call in ("getattr", "builtins.getattr") and len(val.args) >= 2:
                    obj_name = _resolve_alias(_get_call_name(val.args[0]), alias_map)
                    attr_lit = _literal_str(val.args[1])
                    if obj_name and attr_lit:
                        resolved_rhs = f"{obj_name}.{attr_lit}"
            if resolved_rhs:
                for tname in target_names:
                    if tname != resolved_rhs:
                        alias_map[tname] = resolved_rhs

    # Build parent map and track FastAPI Depends()/Security() usages, decorators, and auth scheme bindings (A-1)
    parent_map: dict[int, ast.AST] = {}
    for p_node in ast.walk(tree):
        for child in ast.iter_child_nodes(p_node):
            parent_map[id(child)] = p_node

    dep_referenced_names: set[str] = set()
    dep_direct_call_ids: set[int] = set()
    auth_scheme_var_by_call_id: dict[int, str] = {}
    decorator_node_ids: set[int] = set()

    for n in ast.walk(tree):
        if isinstance(n, ast.Call):
            fn_short = _get_call_name(n.func).rsplit(".", 1)[-1]
            if fn_short in ("Depends", "Security"):
                for arg in list(n.args) + [kw.value for kw in n.keywords]:
                    if isinstance(arg, ast.Name):
                        dep_referenced_names.add(arg.id)
                    elif isinstance(arg, ast.Attribute):
                        dep_referenced_names.add(_get_call_name(arg))
                    elif isinstance(arg, ast.Call):
                        dep_direct_call_ids.add(id(arg))
        elif isinstance(n, ast.Assign) and isinstance(n.value, ast.Call):
            v_short = _get_call_name(n.value.func).rsplit(".", 1)[-1]
            if v_short in ("OAuth2PasswordBearer", "HTTPBearer"):
                for tgt in n.targets:
                    if isinstance(tgt, ast.Name):
                        auth_scheme_var_by_call_id[id(n.value)] = tgt.id
        elif isinstance(n, ast.AnnAssign) and isinstance(n.value, ast.Call):
            v_short = _get_call_name(n.value.func).rsplit(".", 1)[-1]
            if v_short in ("OAuth2PasswordBearer", "HTTPBearer") and isinstance(n.target, ast.Name):
                auth_scheme_var_by_call_id[id(n.value)] = n.target.id
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for dec in n.decorator_list:
                decorator_node_ids.add(id(dec))

    def _enclosing_func_name(n: ast.AST) -> str | None:
        cur = parent_map.get(id(n))
        while cur is not None:
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef)):
                return cur.name
            cur = parent_map.get(id(cur))
        return None

    _RBAC_TOKENS = ("require_role", "require_permission", "check_role", "rolechecker", "enforce_rbac")
    rbac_applied_names: set[str] = set()

    # Walk AST statements/expressions in deterministic line order
    nodes_ordered = sorted(
        (n for n in ast.walk(tree) if hasattr(n, "lineno")),
        key=lambda n: (getattr(n, "lineno", 0), getattr(n, "col_offset", 0)),
    )

    seen_keys: set[tuple[str, int]] = set()

    for node in nodes_ordered:
        lineno = getattr(node, "lineno", 1)
        end_lineno = getattr(node, "end_lineno", lineno) or lineno

        # 1. Analyze Function / Method Calls
        if isinstance(node, ast.Call):
            call_name = _get_call_name(node.func)
            low_name = call_name.lower()
            kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg}

            # --- LLM / AI SDK Detection ---
            if call_name in ("OpenAI", "AsyncOpenAI", "openai.OpenAI", "openai.AsyncOpenAI"):
                has_custom_base_url = "base_url" in kw_map
                if has_custom_base_url:
                    tags = ["llm_sdk_detected", "openai_compatible_client", "llm_direct_commercial_client"]
                    summary = (
                        f"OpenAI-compatible SDK client initialized via `{call_name}(base_url=...)` "
                        "(custom endpoint; provider not assumed from SDK alone)."
                    )
                    provider = "openai_compatible"
                else:
                    tags = ["llm_sdk_detected", "openai_sdk", "llm_direct_commercial_client"]
                    summary = f"OpenAI SDK client initialized via `{call_name}()`."
                    provider = "openai"
                collector.add(
                    domain="llm_ai_sdk",
                    prefix="LLM",
                    control_tags=tags,
                    summary=summary,
                    signal="info",
                    file_path=rel_path,
                    line_start=lineno,
                    line_end=end_lineno,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"provider": provider, "call": call_name, "custom_base_url": has_custom_base_url},
                )

            elif call_name in ("AzureOpenAI", "AsyncAzureOpenAI", "openai.AzureOpenAI"):
                collector.add(
                    domain="llm_ai_sdk",
                    prefix="LLM",
                    control_tags=["llm_sdk_detected", "enterprise_ai_endpoint", "azure_openai"],
                    summary=f"Azure OpenAI SDK client initialized via `{call_name}()`.",
                    signal="positive",
                    file_path=rel_path,
                    line_start=lineno,
                    line_end=end_lineno,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"provider": "azure_openai", "call": call_name},
                )

            elif call_name in ("Anthropic", "AsyncAnthropic", "anthropic.Anthropic", "anthropic.AsyncAnthropic"):
                has_custom_base_url = "base_url" in kw_map
                prov_tag = "anthropic_compatible_client" if has_custom_base_url else "anthropic_sdk"
                provider = "anthropic_compatible" if has_custom_base_url else "anthropic"
                summary = (
                    f"Anthropic-compatible SDK client initialized via `{call_name}(base_url=...)`."
                    if has_custom_base_url
                    else f"Anthropic SDK client initialized via `{call_name}()`."
                )
                collector.add(
                    domain="llm_ai_sdk",
                    prefix="LLM",
                    control_tags=["llm_sdk_detected", prov_tag, "llm_direct_commercial_client"],
                    summary=summary,
                    signal="info",
                    file_path=rel_path,
                    line_start=lineno,
                    line_end=end_lineno,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"provider": provider, "call": call_name, "custom_base_url": has_custom_base_url},
                )

            elif call_name in ("genai.Client", "google.genai.Client") or low_name.endswith("vertexai.init"):
                is_vertex = _literal_bool(kw_map.get("vertexai")) is True or "vertexai" in low_name
                if is_vertex:
                    tags = ["llm_sdk_detected", "enterprise_ai_endpoint", "google_vertex_ai"]
                    summary = f"Google Cloud Vertex AI SDK client initialized via `{call_name}()`."
                else:
                    tags = ["llm_sdk_detected", "google_genai_sdk", "llm_direct_commercial_client"]
                    summary = f"Google GenAI SDK client initialized via `{call_name}()`."
                collector.add(
                    domain="llm_ai_sdk",
                    prefix="LLM",
                    control_tags=tags,
                    summary=summary,
                    signal="positive" if is_vertex else "info",
                    file_path=rel_path,
                    line_start=lineno,
                    line_end=end_lineno,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"provider": "google_vertex_ai" if is_vertex else "google_genai", "vertexai": is_vertex},
                )

            elif call_name in (
                "ChatOpenAI",
                "langchain_openai.ChatOpenAI",
                "ChatAnthropic",
                "langchain_anthropic.ChatAnthropic",
                "ChatGoogleGenerativeAI",
                "langchain_google_genai.ChatGoogleGenerativeAI",
                "ChatLiteLLM",
                "litellm.completion",
                "litellm.acompletion",
            ):
                base_name = call_name.split(".")[-1]
                provider_map = {
                    "ChatOpenAI": ("openai", "openai_sdk", "LangChain OpenAI"),
                    "ChatAnthropic": ("anthropic", "anthropic_sdk", "LangChain Anthropic"),
                    "ChatGoogleGenerativeAI": ("google_genai", "google_genai_sdk", "LangChain Google GenAI"),
                    "ChatLiteLLM": ("litellm", "litellm_sdk", "LiteLLM"),
                    "completion": ("litellm", "litellm_sdk", "LiteLLM"),
                    "acompletion": ("litellm", "litellm_sdk", "LiteLLM"),
                }
                prov, prov_tag, label = provider_map[base_name]
                has_custom_base_url = base_name == "ChatOpenAI" and ("base_url" in kw_map or "openai_api_base" in kw_map)
                if has_custom_base_url:
                    prov, prov_tag, label = ("openai_compatible", "openai_compatible_client", "LangChain OpenAI-compatible")
                collector.add(
                    domain="llm_ai_sdk",
                    prefix="LLM",
                    control_tags=["llm_sdk_detected", prov_tag, "llm_direct_commercial_client"],
                    summary=f"{label} SDK client initialized via `{call_name}()`.",
                    signal="info",
                    file_path=rel_path,
                    line_start=lineno,
                    line_end=end_lineno,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"provider": prov, "call": call_name, "custom_base_url": has_custom_base_url},
                )

            elif call_name in (
                "AzureChatOpenAI",
                "langchain_openai.AzureChatOpenAI",
                "ChatBedrock",
                "ChatBedrockConverse",
                "langchain_aws.ChatBedrock",
                "langchain_aws.ChatBedrockConverse",
                "ChatVertexAI",
                "langchain_google_vertexai.ChatVertexAI",
            ):
                base_name = call_name.split(".")[-1]
                ent_map = {
                    "AzureChatOpenAI": ("azure_openai", "azure_openai", "Azure OpenAI (LangChain)"),
                    "ChatBedrock": ("aws_bedrock", "aws_bedrock", "AWS Bedrock (LangChain)"),
                    "ChatBedrockConverse": ("aws_bedrock", "aws_bedrock", "AWS Bedrock Converse (LangChain)"),
                    "ChatVertexAI": ("google_vertex_ai", "google_vertex_ai", "Google Vertex AI (LangChain)"),
                }
                prov, prov_tag, label = ent_map[base_name]
                collector.add(
                    domain="llm_ai_sdk",
                    prefix="LLM",
                    control_tags=["llm_sdk_detected", "enterprise_ai_endpoint", prov_tag],
                    summary=f"Enterprise {label} client initialized via `{call_name}()`.",
                    signal="positive",
                    file_path=rel_path,
                    line_start=lineno,
                    line_end=end_lineno,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"provider": prov, "call": call_name},
                )

            elif low_name.endswith("boto3.client") or low_name == "boto3.client":
                service_name = _literal_str(node.args[0]) if node.args else _literal_str(kw_map.get("service_name"))
                if service_name in ("bedrock-runtime", "bedrock"):
                    collector.add(
                        domain="llm_ai_sdk",
                        prefix="LLM",
                        control_tags=["llm_sdk_detected", "enterprise_ai_endpoint", "aws_bedrock"],
                        summary=f"AWS Bedrock runtime SDK client initialized via `boto3.client('{service_name}')`.",
                        signal="positive",
                        file_path=rel_path,
                        line_start=lineno,
                        line_end=end_lineno,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"provider": "aws_bedrock", "service": service_name},
                    )
                elif service_name == "secretsmanager":
                    counters["env_secret_reads"] += 1
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="SEC",
                        control_tags=["secret_manager_used"],
                        summary="AWS Secrets Manager client used for runtime credential retrieval.",
                        signal="positive",
                        file_path=rel_path,
                        line_start=lineno,
                        line_end=end_lineno,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"service": "aws_secretsmanager"},
                    )

            # Inference calls with `store=False` / `store=True`
            if any(
                low_name.endswith(suffix)
                for suffix in (
                    ".completions.create",
                    ".responses.create",
                    ".messages.create",
                    ".generate_content",
                    ".invoke_model",
                )
            ):
                store_val = _literal_bool(kw_map.get("store"))
                if store_val is False:
                    collector.add(
                        domain="llm_ai_sdk",
                        prefix="LLM",
                        control_tags=["llm_response_storage_disabled", "llm_inference_call"],
                        summary=f"Disables response storage API on this call (`{call_name}(..., store=False)`).",
                        signal="info",
                        file_path=rel_path,
                        line_start=lineno,
                        line_end=end_lineno,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"call": call_name, "store": False},
                    )
                elif store_val is True:
                    collector.add(
                        domain="llm_ai_sdk",
                        prefix="LLM",
                        control_tags=["llm_data_retention_enabled", "llm_inference_call"],
                        summary=f"LLM inference call `{call_name}()` explicitly enables upstream payload storage (`store=True`).",
                        signal="warning",
                        file_path=rel_path,
                        line_start=lineno,
                        line_end=end_lineno,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"call": call_name, "store": True},
                    )

            # --- MCP / Agent Tool Definitions ---
            has_mcp_py_import = "mcp" in imported_modules or "fastmcp" in imported_modules
            mcp_kw_present = bool(
                {"annotations", "inputSchema", "input_schema", "readOnlyHint", "destructiveHint", "read_only_hint", "destructive_hint"}
                & set(kw_map.keys())
            )
            is_mcp_tool_call = False
            if call_name in ("ToolAnnotations", "types.ToolAnnotations"):
                is_mcp_tool_call = has_mcp_py_import or mcp_kw_present
            elif call_name in ("Tool", "types.Tool"):
                # Only treat Tool / types.Tool as MCP when mcp/fastmcp is imported (prevents google.genai.types.Tool FPs)
                is_mcp_tool_call = has_mcp_py_import
            elif call_name.endswith(".tool"):
                receiver = call_name.rsplit(".", 1)[0].lower()
                receiver_is_mcp = any(tok in receiver for tok in ("mcp", "server", "fastmcp"))
                is_mcp_tool_call = receiver_is_mcp or mcp_kw_present or (has_mcp_py_import and bool(node.args or kw_map))

            if is_mcp_tool_call:
                ro = _literal_bool(kw_map.get("readOnlyHint"))
                if ro is None:
                    ro = _literal_bool(kw_map.get("read_only_hint"))
                destr = _literal_bool(kw_map.get("destructiveHint"))
                if destr is None:
                    destr = _literal_bool(kw_map.get("destructive_hint"))
                schema_node = kw_map.get("inputSchema") if "inputSchema" in kw_map else kw_map.get("input_schema")
                has_schema = _is_non_empty_py_schema(schema_node)
                ann_node = kw_map.get("annotations")
                if ann_node is not None:
                    ann_src = ast.unparse(ann_node)
                    if ro is None:
                        if "readOnlyHint=True" in ann_src or "read_only_hint=True" in ann_src:
                            ro = True
                        elif "readOnlyHint=False" in ann_src or "read_only_hint=False" in ann_src:
                            ro = False
                    if destr is None:
                        if "destructiveHint=True" in ann_src or "destructive_hint=True" in ann_src:
                            destr = True
                        elif "destructiveHint=False" in ann_src or "destructive_hint=False" in ann_src:
                            destr = False

                tags = ["mcp_tool_defined"]
                if has_schema:
                    tags.append("mcp_input_schema")
                if ro is not None or destr is not None:
                    tags.append("mcp_tool_annotations")
                if ro is True:
                    tags.append("mcp_readonly_boundary")
                if destr is False:
                    tags.append("mcp_non_destructive_declared")
                elif destr is True:
                    tags.append("mcp_destructive_tool_declared")

                tool_name = _literal_str(kw_map.get("name")) or (
                    _literal_str(node.args[0]) if node.args else call_name
                )
                key = ("mcp_call", lineno)
                if key not in seen_keys:
                    seen_keys.add(key)
                    collector.add(
                        domain="mcp_agent_tools",
                        prefix="MCP",
                        control_tags=tags,
                        summary=(
                            f"MCP tool declaration `{tool_name}` via `{call_name}()` "
                            f"(readOnlyHint={ro}, destructiveHint={destr}, inputSchema={has_schema})."
                        ),
                        signal="positive" if destr is not True else "warning",
                        file_path=rel_path,
                        line_start=lineno,
                        line_end=end_lineno,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={
                            "tool_name": tool_name,
                            "readOnlyHint": ro,
                            "destructiveHint": destr,
                            "has_input_schema": has_schema,
                        },
                    )

            # --- Dangerous Execution Primitives (with import-alias & dynamic-import resolution) ---
            resolved_call = _resolve_alias(call_name, alias_map)
            is_dangerous = False
            danger_reason = ""

            # Chained dynamic import or getattr call:
            # __import__('os').system(cmd), importlib.import_module('os').system(cmd), getattr(os, 'system')(cmd)
            if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Call):
                inner_call = _resolve_alias(_get_call_name(node.func.value.func), alias_map)
                if inner_call in ("__import__", "importlib.import_module"):
                    mod_arg = node.func.value.args[0] if node.func.value.args else None
                    mod_lit = _literal_str(mod_arg)
                    attr_name = node.func.attr
                    if (
                        mod_lit is None
                        or mod_lit.split(".")[0] in _DYNAMIC_DANGEROUS_MODULES
                        or attr_name in _DYNAMIC_DANGEROUS_ATTRS
                    ):
                        is_dangerous = True
                        mod_label = repr(mod_lit) if mod_lit else "<dynamic>"
                        danger_reason = (
                            f"Dynamic import execution `{inner_call}({mod_label}).{attr_name}()` detected."
                        )
            elif isinstance(node.func, ast.Call):
                inner_call = _resolve_alias(_get_call_name(node.func.func), alias_map)
                if inner_call in ("getattr", "builtins.getattr") and len(node.func.args) >= 2:
                    obj_name = _resolve_alias(_get_call_name(node.func.args[0]), alias_map)
                    attr_lit = _literal_str(node.func.args[1])
                    if (
                        obj_name.split(".")[0] in _DYNAMIC_DANGEROUS_MODULES
                        or attr_lit is None
                        or attr_lit in _DYNAMIC_DANGEROUS_ATTRS
                    ):
                        is_dangerous = True
                        attr_disp = repr(attr_lit) if attr_lit else "<dynamic>"
                        danger_reason = (
                            f"Dynamic attribute execution `getattr({obj_name or '<expr>'}, {attr_disp})()` detected."
                        )

            if not is_dangerous and resolved_call in (
                "eval",
                "exec",
                "compile",
                "builtins.eval",
                "builtins.exec",
                "builtins.compile",
                "os.system",
                "os.popen",
                "subprocess.getoutput",
                "subprocess.getstatusoutput",
                "asyncio.create_subprocess_shell",
                "pickle.loads",
                "pickle.load",
                *_OS_EXEC_SPAWN_FUNCS,
            ):
                is_dangerous = True
                danger_reason = f"Unsafe dynamic execution or deserialization primitive `{resolved_call}()` detected."
            elif not is_dangerous and resolved_call in (
                "subprocess.run",
                "subprocess.Popen",
                "subprocess.call",
                "subprocess.check_output",
                "subprocess.check_call",
            ):
                shell_true = _literal_bool(kw_map.get("shell")) is True
                cmd_arg = node.args[0] if node.args else kw_map.get("args")
                is_literal_argv_list = isinstance(cmd_arg, (ast.List, ast.Tuple)) and not shell_true
                invokes_shell_argv = False
                shell_exe_disp = ""
                if is_literal_argv_list and isinstance(cmd_arg, (ast.List, ast.Tuple)) and cmd_arg.elts:
                    first_lit = _literal_str(cmd_arg.elts[0])
                    if first_lit is not None:
                        exe_base = first_lit.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
                        rest_lits = {(_literal_str(el) or "").lower() for el in cmd_arg.elts[1:]}
                        if exe_base in _SHELL_EXECUTABLES and bool(rest_lits & _SHELL_EXEC_FLAGS):
                            invokes_shell_argv = True
                            shell_exe_disp = first_lit
                if invokes_shell_argv:
                    is_dangerous = True
                    danger_reason = (
                        f"Subprocess shell invocation `{resolved_call}(['{shell_exe_disp}', '-c', ...])` detected."
                    )
                elif is_literal_argv_list:
                    collector.add(
                        domain="mcp_agent_tools",
                        prefix="SUBP",
                        control_tags=["subprocess_parameterized"],
                        summary=f"Parameterized non-shell subprocess call `{resolved_call}([...])` detected (`shell=False`).",
                        signal="warning",
                        file_path=rel_path,
                        line_start=lineno,
                        line_end=end_lineno,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"call": resolved_call, "shell": False, "parameterized": True},
                    )
                else:
                    is_dangerous = True
                    danger_reason = (
                        f"Subprocess execution `{resolved_call}()` detected"
                        + (
                            " with `shell=True` (high command-injection risk)."
                            if shell_true
                            else " with dynamic non-list command arguments."
                        )
                    )
            elif not is_dangerous and resolved_call == "yaml.load":
                loader_node = kw_map.get("Loader")
                if loader_node is None and len(node.args) >= 2:
                    loader_node = node.args[1]
                if loader_node is None:
                    is_dangerous = True
                    danger_reason = "Unsafe `yaml.load()` without explicit SafeLoader."
                else:
                    loader_name = _resolve_alias(_get_call_name(loader_node), alias_map)
                    if loader_name not in _SAFE_YAML_LOADERS:
                        is_dangerous = True
                        loader_disp = loader_name or ast.unparse(loader_node)
                        danger_reason = f"Unsafe `yaml.load()` with non-SafeLoader (`{loader_disp}`)."

            if is_dangerous:
                counters["dangerous_exec"] += 1
                collector.add(
                    domain="mcp_agent_tools",
                    prefix="RCE",
                    control_tags=["dangerous_execution", "rce_surface"],
                    summary=danger_reason,
                    signal="risk",
                    file_path=rel_path,
                    line_start=lineno,
                    line_end=end_lineno,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"call": resolved_call or call_name},
                )

            # --- Authentication & RBAC Detection ---
            short_call = call_name.rsplit(".", 1)[-1]
            if short_call in ("OAuth2PasswordBearer", "HTTPBearer"):
                key = ("auth", lineno)
                if key not in seen_keys:
                    seen_keys.add(key)
                    bound_var = auth_scheme_var_by_call_id.get(id(node))
                    is_applied_scheme = (
                        id(node) in dep_direct_call_ids
                        or (bound_var is not None and bound_var in dep_referenced_names)
                    )
                    if is_applied_scheme:
                        collector.add(
                            domain="auth_access_control",
                            prefix="IAM",
                            control_tags=["auth_jwt_oauth"],
                            summary=f"Token-based authentication scheme `{call_name}()` applied via `Depends()`/`Security()`.",
                            signal="positive",
                            file_path=rel_path,
                            line_start=lineno,
                            line_end=end_lineno,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"mechanism": call_name},
                        )
                    else:
                        collector.add(
                            domain="auth_access_control",
                            prefix="IAM",
                            control_tags=["auth_scheme_declared_unused"],
                            summary=f"Auth scheme `{call_name}()` is instantiated but not referenced in `Depends()`/`Security()` in this file.",
                            signal="info",
                            file_path=rel_path,
                            line_start=lineno,
                            line_end=end_lineno,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"mechanism": call_name, "unused": True},
                        )
            elif call_name in (
                "jwt.decode",
                "jose.jwt.decode",
                "PyJWT.decode",
            ) or low_name.endswith(".jwt.decode"):
                key = ("auth", lineno)
                if key not in seen_keys:
                    seen_keys.add(key)
                    call_src = ast.unparse(node)
                    insecure_jwt = bool(
                        re.search(r"""['"]verify_signature['"]\s*:\s*False\b""", call_src)
                        or re.search(r"\bverify\s*=\s*False\b", call_src)
                        or re.search(r"""algorithms\s*=\s*\[[^\]]*['"]none['"]""", call_src, re.IGNORECASE)
                    )
                    if insecure_jwt:
                        collector.add(
                            domain="auth_access_control",
                            prefix="IAM",
                            control_tags=["insecure_jwt_verification"],
                            summary=(
                                f"Insecure JWT decoding via `{call_name}()` detected "
                                f"(`verify_signature=False`, `verify=False`, or `alg=none`)."
                            ),
                            signal="risk",
                            file_path=rel_path,
                            line_start=lineno,
                            line_end=end_lineno,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"mechanism": call_name, "insecure": True},
                        )
                    else:
                        collector.add(
                            domain="auth_access_control",
                            prefix="IAM",
                            control_tags=["auth_jwt_oauth"],
                            summary=f"JWT signature decoding pattern detected via `{call_name}()`.",
                            signal="positive",
                            file_path=rel_path,
                            line_start=lineno,
                            line_end=end_lineno,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"mechanism": call_name},
                        )

            if any(tok in low_name for tok in _RBAC_TOKENS):
                enc_fn = _enclosing_func_name(node)
                is_self_call = enc_fn is not None and enc_fn.lower() == short_call.lower()
                is_rbac_applied = (
                    id(node) in decorator_node_ids
                    or id(node) in dep_direct_call_ids
                    or (enc_fn is not None and not is_self_call)
                )
                if is_rbac_applied:
                    rbac_applied_names.add(short_call.lower())
                    key = ("rbac", lineno)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        collector.add(
                            domain="auth_access_control",
                            prefix="IAM",
                            control_tags=["rbac_enforced"],
                            summary=f"Role-Based Access Control (RBAC) guard `{call_name}()` applied.",
                            signal="positive",
                            file_path=rel_path,
                            line_start=lineno,
                            line_end=end_lineno,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"rbac_call": call_name},
                        )
            elif short_call in ("Depends", "Security"):
                for arg in node.args:
                    if isinstance(arg, (ast.Name, ast.Attribute)):
                        arg_name = _get_call_name(arg)
                        if any(tok in arg_name.lower() for tok in _RBAC_TOKENS):
                            rbac_applied_names.add(arg_name.rsplit(".", 1)[-1].lower())
                            key = ("rbac", lineno)
                            if key not in seen_keys:
                                seen_keys.add(key)
                                collector.add(
                                    domain="auth_access_control",
                                    prefix="IAM",
                                    control_tags=["rbac_enforced"],
                                    summary=f"Role-Based Access Control (RBAC) guard `{arg_name}` applied via `{short_call}()`.",
                                    signal="positive",
                                    file_path=rel_path,
                                    line_start=lineno,
                                    line_end=end_lineno,
                                    file_sha256=file_sha256,
                                    lines=lines,
                                    metadata={"rbac_call": arg_name},
                                )

            # --- TLS / HTTPS Middleware ---
            if call_name == "HTTPSRedirectMiddleware" or (
                call_name.endswith(".add_middleware")
                and node.args
                and _get_call_name(node.args[0]) == "HTTPSRedirectMiddleware"
            ):
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="TLS",
                    control_tags=["encryption_in_transit", "tls_enforced"],
                    summary="Application-layer HTTPS redirect middleware (`HTTPSRedirectMiddleware`) enabled.",
                    signal="positive",
                    file_path=rel_path,
                    line_start=lineno,
                    line_end=end_lineno,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"middleware": "HTTPSRedirectMiddleware"},
                )

            # --- Environment-based Secret Loading ---
            if resolved_call in ("os.getenv", "os.environ.get"):
                arg0 = _literal_str(node.args[0]) if node.args else ""
                if arg0 and any(k in arg0.upper() for k in ("KEY", "SECRET", "TOKEN", "PASSWORD")):
                    counters["env_secret_reads"] += 1

        # 1b. Environment-based Secret Loading via os.environ["..."] (Load context only)
        elif isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load):
            base_name = _resolve_alias(_get_call_name(node.value), alias_map)
            if base_name == "os.environ":
                key_lit = _literal_str(node.slice)
                if key_lit and any(k in key_lit.upper() for k in ("KEY", "SECRET", "TOKEN", "PASSWORD")):
                    counters["env_secret_reads"] += 1

        # 2. Analyze Function Definitions (bare RBAC decorators; unused RBAC defs are info-only)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                if isinstance(dec, (ast.Name, ast.Attribute)):
                    dec_name = _get_call_name(dec)
                    if any(tok in dec_name.lower() for tok in _RBAC_TOKENS):
                        rbac_applied_names.add(dec_name.rsplit(".", 1)[-1].lower())
                        dec_line = getattr(dec, "lineno", lineno)
                        key = ("rbac", dec_line)
                        if key not in seen_keys:
                            seen_keys.add(key)
                            collector.add(
                                domain="auth_access_control",
                                prefix="IAM",
                                control_tags=["rbac_enforced"],
                                summary=f"Role-Based Access Control (RBAC) decorator `@{dec_name}` applied.",
                                signal="positive",
                                file_path=rel_path,
                                line_start=dec_line,
                                line_end=dec_line,
                                file_sha256=file_sha256,
                                lines=lines,
                                metadata={"rbac_call": dec_name},
                            )
            low_fn = node.name.lower()
            if any(tok in low_fn for tok in _RBAC_TOKENS):
                key = ("rbac_def", lineno)
                if key not in seen_keys:
                    seen_keys.add(key)
                    # Record as info-only; a definition alone never counts as RBAC enforcement.
                    collector.add(
                        domain="auth_access_control",
                        prefix="IAM",
                        control_tags=["rbac_guard_declared_unused"],
                        summary=f"RBAC guard function `{node.name}()` declared (definition alone does not confirm application on routes).",
                        signal="info",
                        file_path=rel_path,
                        line_start=lineno,
                        line_end=min(end_lineno, lineno + 8),
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"function": node.name},
                    )

        # 3. Analyze Dict literals for MCP tool schemas / annotations
        elif isinstance(node, ast.Dict):
            dict_keys = {_literal_str(k) for k in node.keys if _literal_str(k)}
            if {"readOnlyHint", "destructiveHint"} & dict_keys or "inputSchema" in dict_keys:
                kv = {_literal_str(k): v for k, v in zip(node.keys, node.values) if _literal_str(k)}
                ro = _literal_bool(kv.get("readOnlyHint"))
                destr = _literal_bool(kv.get("destructiveHint"))
                has_schema = _is_non_empty_py_schema(kv.get("inputSchema"))
                tags = ["mcp_tool_defined"]
                if has_schema:
                    tags.append("mcp_input_schema")
                if ro is not None or destr is not None:
                    tags.append("mcp_tool_annotations")
                if ro is True:
                    tags.append("mcp_readonly_boundary")
                if destr is False:
                    tags.append("mcp_non_destructive_declared")
                elif destr is True:
                    tags.append("mcp_destructive_tool_declared")
                tool_name = _literal_str(kv.get("name")) or "tool_spec"
                key = ("mcp_dict", lineno)
                if key not in seen_keys:
                    seen_keys.add(key)
                    collector.add(
                        domain="mcp_agent_tools",
                        prefix="MCP",
                        control_tags=tags,
                        summary=(
                            f"Structured MCP tool schema `{tool_name}` defined "
                            f"(inputSchema={has_schema}, readOnlyHint={ro}, destructiveHint={destr})."
                        ),
                        signal="positive" if destr is not True else "warning",
                        file_path=rel_path,
                        line_start=lineno,
                        line_end=min(end_lineno, lineno + 10),
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={
                            "tool_name": tool_name,
                            "readOnlyHint": ro,
                            "destructiveHint": destr,
                            "has_input_schema": has_schema,
                        },
                    )

    # Check HSTS header ONLY via Python AST usage (assignment, subscript assignment, call arg, or dict key)
    # Never match comments, docstrings, or bare string expression statements.
    def _is_hsts_const(n: ast.AST | None) -> bool:
        return (
            isinstance(n, ast.Constant)
            and isinstance(n.value, str)
            and "strict-transport-security" in n.value.lower()
        )

    hsts_lineno: int | None = None
    for node in nodes_ordered:
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for tgt in targets:
                if isinstance(tgt, ast.Subscript) and _is_hsts_const(tgt.slice):
                    hsts_lineno = getattr(node, "lineno", 1)
                    break
            if hsts_lineno is None and _is_hsts_const(node.value):
                hsts_lineno = getattr(node, "lineno", 1)
        elif isinstance(node, ast.Call):
            if any(_is_hsts_const(a) for a in node.args) or any(_is_hsts_const(kw.value) for kw in node.keywords):
                hsts_lineno = getattr(node, "lineno", 1)
        elif isinstance(node, ast.Dict):
            if any(_is_hsts_const(k) for k in node.keys):
                hsts_lineno = getattr(node, "lineno", 1)
        if hsts_lineno is not None:
            break

    if hsts_lineno is not None:
        collector.add(
            domain="iac_encryption_infra",
            prefix="TLS",
            control_tags=["encryption_in_transit", "tls_enforced", "hsts_header"],
            summary="HTTP Strict-Transport-Security (HSTS) header string referenced in executable code.",
            signal="positive",
            file_path=rel_path,
            line_start=hsts_lineno,
            line_end=hsts_lineno,
            file_sha256=file_sha256,
            lines=lines,
            metadata={"header": "Strict-Transport-Security"},
        )

    for idx, line in enumerate(lines, start=1):
        if re.search(r"\baudit_log(?:ger)?\b", line, re.IGNORECASE) and not line.strip().startswith("#"):
            collector.add(
                domain="logging_monitoring",
                prefix="LOG",
                control_tags=["audit_logging"],
                summary="Application-layer security audit logger referenced for event tracking.",
                signal="positive",
                file_path=rel_path,
                line_start=idx,
                line_end=idx,
                file_sha256=file_sha256,
                lines=lines,
                metadata={"logger": "audit_logger"},
            )
            break

    # Detect direct commercial LLM HTTP endpoint string literals (non-docstring AST string constants, B-3)
    seen_llm_hosts: set[tuple[str, int]] = set()
    for node in nodes_ordered:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            parent = parent_map.get(id(node))
            if isinstance(parent, ast.Expr):
                continue
            hm = _DIRECT_LLM_HOST_RE.search(node.value)
            if hm:
                host = hm.group(1).lower()
                ln_no = getattr(node, "lineno", 1)
                if (host, ln_no) not in seen_llm_hosts:
                    seen_llm_hosts.add((host, ln_no))
                    collector.add(
                        domain="llm_ai_sdk",
                        prefix="LLM",
                        control_tags=["direct_llm_http_endpoint"],
                        summary=f"Direct commercial LLM HTTP endpoint host `{host}` referenced in string literal.",
                        signal="warning",
                        file_path=rel_path,
                        line_start=ln_no,
                        line_end=ln_no,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"host": host},
                    )

    if star_imported_exec_modules and counters["dangerous_exec"] == 0:
        counters["exec_incomplete"] += 1
        mods = ", ".join(sorted(star_imported_exec_modules))
        collector.add(
            domain="mcp_agent_tools",
            prefix="AST",
            control_tags=["exec_analysis_incomplete"],
            summary=f"Star import from `{mods}` prevents complete static execution-call resolution; manual review required.",
            signal="warning",
            file_path=rel_path,
            line_start=1,
            line_end=1,
            file_sha256=file_sha256,
            lines=lines,
            metadata={"modules": sorted(star_imported_exec_modules)},
        )

    return counters


def _analyze_js_ts_file(
    rel_path: str,
    content: str,
    lines: list[str],
    file_sha256: str,
    collector: _FactCollector | _RiskOnlyCollector,
    *,
    imported_sdks: dict[str, tuple[tuple[str, ...], str, int, str, list[str]]] | None = None,
) -> dict[str, int]:
    """Deterministic TypeScript/JavaScript static analyzer for MCP tools, LLM SDKs, and RCE primitives."""
    counters = {"dangerous_exec": 0, "env_secret_reads": 0, "exec_incomplete": 0}
    seen_keys: set[tuple[str, int]] = set()

    if imported_sdks is not None:
        for idx, raw_line in enumerate(lines, start=1):
            stripped_imp = raw_line.strip()
            if not stripped_imp or stripped_imp.startswith(("//", "*", "/*")):
                continue
            for m in re.finditer(r"""(?:from\s+|require\(\s*)['"]([^'"]+)['"]""", stripped_imp):
                spec = m.group(1).strip()
                if spec.startswith(".") or spec.startswith("/"):
                    continue
                if spec.startswith("@"):
                    pkg_name = "/".join(spec.split("/")[:2]).lower()
                else:
                    pkg_name = spec.split("/", 1)[0].lower()
                if pkg_name in SUBPROCESSOR_CATALOG and pkg_name not in imported_sdks:
                    imported_sdks[pkg_name] = ((pkg_name,), rel_path, idx, file_sha256, lines)

    # Track identifiers explicitly bound to child_process / vm / execa / shelljs / zx
    cp_namespaces: set[str] = set()
    cp_exec_idents: set[str] = set()
    cp_sync_idents: set[str] = set()
    cp_spawn_idents: set[str] = set()
    vm_namespaces: set[str] = set()
    vm_run_idents: set[str] = set()
    vm_script_idents: set[str] = set()
    execa_idents: set[str] = set()
    execa_cmd_idents: set[str] = set()
    shelljs_namespaces: set[str] = set()
    shelljs_exec_idents: set[str] = set()
    has_zx_import = False
    has_exec_module_import = False

    # import * as cp from "child_process" / import cp from "node:child_process"
    for m in re.finditer(
        r"""\bimport\s+(?:\*\s+as\s+)?([A-Za-z_$][\w$]*)\s+from\s+['"](?:node:)?child_process['"]""",
        content,
    ):
        cp_namespaces.add(m.group(1))
        has_exec_module_import = True
    # const cp = require("child_process")
    for m in re.finditer(
        r"""\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\(\s*['"](?:node:)?child_process['"]\s*\)""",
        content,
    ):
        cp_namespaces.add(m.group(1))
        has_exec_module_import = True
    # import { exec, execSync as es, spawn } from "child_process"
    for m in re.finditer(
        r"""\bimport\s*\{([^}]+)\}\s*from\s+['"](?:node:)?child_process['"]""",
        content,
    ):
        has_exec_module_import = True
        for part in m.group(1).split(","):
            part = part.strip()
            if not part:
                continue
            as_m = re.match(r"^([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?$", part)
            if not as_m:
                continue
            orig, bound = as_m.group(1), as_m.group(2) or as_m.group(1)
            if orig == "exec":
                cp_exec_idents.add(bound)
            elif orig in ("execSync", "execFileSync"):
                cp_sync_idents.add(bound)
            elif orig in ("spawn", "spawnSync", "execFile"):
                cp_spawn_idents.add(bound)
    # const { exec, execSync: es, spawn } = require("child_process")
    for m in re.finditer(
        r"""\b(?:const|let|var)\s*\{([^}]+)\}\s*=\s*require\(\s*['"](?:node:)?child_process['"]\s*\)""",
        content,
    ):
        has_exec_module_import = True
        for part in m.group(1).split(","):
            part = part.strip()
            if not part:
                continue
            col_m = re.match(r"^([A-Za-z_$][\w$]*)(?:\s*:\s*([A-Za-z_$][\w$]*))?$", part)
            if not col_m:
                continue
            orig, bound = col_m.group(1), col_m.group(2) or col_m.group(1)
            if orig == "exec":
                cp_exec_idents.add(bound)
            elif orig in ("execSync", "execFileSync"):
                cp_sync_idents.add(bound)
            elif orig in ("spawn", "spawnSync", "execFile"):
                cp_spawn_idents.add(bound)

    # Destructuring or member alias from a default/namespace child_process import:
    # const { exec: go } = cp; / const go = cp.exec;
    if cp_namespaces:
        cp_ns_alt = "|".join(re.escape(n) for n in sorted(cp_namespaces))
        for m in re.finditer(
            rf"""\b(?:const|let|var)\s*\{{([^}}]+)\}}\s*=\s*(?:{cp_ns_alt})\b""",
            content,
        ):
            for part in m.group(1).split(","):
                part = part.strip()
                if not part:
                    continue
                col_m = re.match(r"^([A-Za-z_$][\w$]*)(?:\s*:\s*([A-Za-z_$][\w$]*))?$", part)
                if not col_m:
                    continue
                orig, bound = col_m.group(1), col_m.group(2) or col_m.group(1)
                if orig == "exec":
                    cp_exec_idents.add(bound)
                elif orig in ("execSync", "execFileSync"):
                    cp_sync_idents.add(bound)
                elif orig in ("spawn", "spawnSync", "execFile"):
                    cp_spawn_idents.add(bound)
        for m in re.finditer(
            rf"""\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:{cp_ns_alt})\.(exec|execSync|execFileSync|spawn|spawnSync|execFile)\b""",
            content,
        ):
            bound, orig = m.group(1), m.group(2)
            if orig == "exec":
                cp_exec_idents.add(bound)
            elif orig in ("execSync", "execFileSync"):
                cp_sync_idents.add(bound)
            else:
                cp_spawn_idents.add(bound)

    # util.promisify(exec) / promisify(cp.exec) aliasing
    for m in re.finditer(
        r"""\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:[A-Za-z_$][\w$]*\.)?promisify\(\s*([A-Za-z_$][\w$.]*)\s*\)""",
        content,
    ):
        bound, target = m.group(1), m.group(2)
        if target in cp_exec_idents or (
            "." in target
            and target.split(".", 1)[0] in cp_namespaces
            and target.split(".", 1)[1] in ("exec", "execFile")
        ):
            cp_exec_idents.add(bound)

    # vm / node:vm imports
    for m in re.finditer(
        r"""\bimport\s+(?:\*\s+as\s+)?([A-Za-z_$][\w$]*)\s+from\s+['"](?:node:)?vm['"]""",
        content,
    ):
        vm_namespaces.add(m.group(1))
        has_exec_module_import = True
    for m in re.finditer(
        r"""\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\(\s*['"](?:node:)?vm['"]\s*\)""",
        content,
    ):
        vm_namespaces.add(m.group(1))
        has_exec_module_import = True
    for m in re.finditer(
        r"""\bimport\s*\{([^}]+)\}\s*from\s+['"](?:node:)?vm['"]""",
        content,
    ):
        has_exec_module_import = True
        for part in m.group(1).split(","):
            as_m = re.match(r"^\s*([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?\s*$", part)
            if not as_m:
                continue
            orig, bound = as_m.group(1), as_m.group(2) or as_m.group(1)
            if orig.startswith("runIn"):
                vm_run_idents.add(bound)
            elif orig == "Script":
                vm_script_idents.add(bound)
    for m in re.finditer(
        r"""\b(?:const|let|var)\s*\{([^}]+)\}\s*=\s*require\(\s*['"](?:node:)?vm['"]\s*\)""",
        content,
    ):
        has_exec_module_import = True
        for part in m.group(1).split(","):
            col_m = re.match(r"^\s*([A-Za-z_$][\w$]*)(?:\s*:\s*([A-Za-z_$][\w$]*))?\s*$", part)
            if not col_m:
                continue
            orig, bound = col_m.group(1), col_m.group(2) or col_m.group(1)
            if orig.startswith("runIn"):
                vm_run_idents.add(bound)
            elif orig == "Script":
                vm_script_idents.add(bound)

    # execa imports
    for m in re.finditer(
        r"""\bimport\s+(?:\*\s+as\s+)?([A-Za-z_$][\w$]*)\s+from\s+['"]execa['"]""",
        content,
    ):
        execa_idents.add(m.group(1))
        has_exec_module_import = True
    for m in re.finditer(
        r"""\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\(\s*['"]execa['"]\s*\)""",
        content,
    ):
        execa_idents.add(m.group(1))
        has_exec_module_import = True
    for m in re.finditer(
        r"""\bimport\s*\{([^}]+)\}\s*from\s+['"]execa['"]""",
        content,
    ):
        has_exec_module_import = True
        for part in m.group(1).split(","):
            as_m = re.match(r"^\s*([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?\s*$", part)
            if not as_m:
                continue
            orig, bound = as_m.group(1), as_m.group(2) or as_m.group(1)
            if orig in ("execaCommand", "execaCommandSync", "$"):
                execa_cmd_idents.add(bound)
            else:
                execa_idents.add(bound)
    for m in re.finditer(
        r"""\b(?:const|let|var)\s*\{([^}]+)\}\s*=\s*require\(\s*['"]execa['"]\s*\)""",
        content,
    ):
        has_exec_module_import = True
        for part in m.group(1).split(","):
            col_m = re.match(r"^\s*([A-Za-z_$][\w$]*)(?:\s*:\s*([A-Za-z_$][\w$]*))?\s*$", part)
            if not col_m:
                continue
            orig, bound = col_m.group(1), col_m.group(2) or col_m.group(1)
            if orig in ("execaCommand", "execaCommandSync", "$"):
                execa_cmd_idents.add(bound)
            else:
                execa_idents.add(bound)

    # shelljs imports
    for m in re.finditer(
        r"""\bimport\s+(?:\*\s+as\s+)?([A-Za-z_$][\w$]*)\s+from\s+['"]shelljs['"]""",
        content,
    ):
        shelljs_namespaces.add(m.group(1))
        has_exec_module_import = True
    for m in re.finditer(
        r"""\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\(\s*['"]shelljs['"]\s*\)""",
        content,
    ):
        shelljs_namespaces.add(m.group(1))
        has_exec_module_import = True
    for m in re.finditer(
        r"""\bimport\s*\{([^}]+)\}\s*from\s+['"]shelljs['"]""",
        content,
    ):
        has_exec_module_import = True
        for part in m.group(1).split(","):
            as_m = re.match(r"^\s*([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?\s*$", part)
            if as_m and as_m.group(1) == "exec":
                shelljs_exec_idents.add(as_m.group(2) or as_m.group(1))

    # zx imports
    if re.search(r"""\b(?:import|require)\b[^\n]*['"]zx(?:/globals)?['"]""", content):
        has_zx_import = True
        has_exec_module_import = True

    ns_alt = "|".join(re.escape(n) for n in sorted(cp_namespaces))
    exec_alt = "|".join(re.escape(n) for n in sorted(cp_exec_idents))
    sync_alt = "|".join(re.escape(n) for n in sorted(cp_sync_idents))
    spawn_alt = "|".join(re.escape(n) for n in sorted(cp_spawn_idents))
    vm_ns_alt = "|".join(re.escape(n) for n in sorted(vm_namespaces))
    vm_run_alt = "|".join(re.escape(n) for n in sorted(vm_run_idents))
    vm_script_alt = "|".join(re.escape(n) for n in sorted(vm_script_idents))
    execa_alt = "|".join(re.escape(n) for n in sorted(execa_idents))
    execa_cmd_alt = "|".join(re.escape(n) for n in sorted(execa_cmd_idents))
    shelljs_ns_alt = "|".join(re.escape(n) for n in sorted(shelljs_namespaces))
    shelljs_exec_alt = "|".join(re.escape(n) for n in sorted(shelljs_exec_idents))

    inline_req_cp_re = re.compile(
        r"""\brequire\(\s*['"](?:node:)?child_process['"]\s*\)\.(exec|execSync|execFileSync|spawn|spawnSync|execFile)\s*\("""
    )
    dyn_import_exec_re = re.compile(
        r"""\bimport\(\s*['"](?:node:)?(child_process|vm|execa|shelljs|zx)['"]\s*\)"""
    )
    js_shell_argv_re = re.compile(
        r"""['"](?:[^'"]*[/\\])?(?:sh|bash|zsh|dash|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)['"]\s*,\s*\[\s*['"](?:-c|/c|-lc|-Command)['"]""",
        re.IGNORECASE,
    )
    ns_exec_re = re.compile(rf"(?<![.\w])(?:{ns_alt})\.(exec|execSync|execFileSync)\s*\(") if ns_alt else None
    ns_spawn_re = re.compile(rf"(?<![.\w])(?:{ns_alt})\.(spawn|spawnSync|execFile)\s*\(") if ns_alt else None
    direct_exec_re = re.compile(rf"(?<![.\w])(?:{exec_alt})\s*\(") if exec_alt else None
    direct_sync_re = re.compile(rf"(?<![.\w])(?:{sync_alt})\s*\(") if sync_alt else None
    direct_spawn_re = re.compile(rf"(?<![.\w])(?:{spawn_alt})\s*\(") if spawn_alt else None
    vm_ns_re = (
        re.compile(rf"(?<![.\w])(?:{vm_ns_alt})\.(?:runIn\w+|Script)\s*\(") if vm_ns_alt else None
    )
    vm_direct_re = (
        re.compile(rf"(?<![.\w])(?:{vm_run_alt})\s*\(") if vm_run_alt else None
    )
    vm_script_re = (
        re.compile(rf"\bnew\s+(?:{vm_script_alt})\s*\(") if vm_script_alt else None
    )
    execa_call_re = re.compile(rf"(?<![.\w])(?:{execa_alt})\s*\(") if execa_alt else None
    execa_cmd_re = re.compile(rf"(?<![.\w])(?:{execa_cmd_alt})\s*(?:\(|`)") if execa_cmd_alt else None
    shelljs_ns_re = re.compile(rf"(?<![.\w])(?:{shelljs_ns_alt})\.exec\s*\(") if shelljs_ns_alt else None
    shelljs_direct_re = re.compile(rf"(?<![.\w])(?:{shelljs_exec_alt})\s*\(") if shelljs_exec_alt else None

    # 1. Count process.env secret lookups
    for m in re.finditer(r"\bprocess\.env\.([A-Z0-9_]+)\b", content):
        env_var = m.group(1)
        if any(tok in env_var for tok in ("KEY", "SECRET", "TOKEN", "PASSWORD")):
            counters["env_secret_reads"] += 1

    # 2. Detect LLM SDK instantiations and store: false / store: true options
    sdk_patterns: tuple[tuple[str, re.Pattern[str], list[str], str], ...] = (
        (
            "openai",
            re.compile(r"\bnew\s+OpenAI\s*\("),
            ["llm_sdk_detected", "openai_sdk"],
            "OpenAI TypeScript/JS SDK client initialized via `new OpenAI()`.",
        ),
        (
            "azure_openai",
            re.compile(r"\bnew\s+AzureOpenAI\s*\("),
            ["llm_sdk_detected", "enterprise_ai_endpoint", "azure_openai"],
            "Azure OpenAI TypeScript/JS SDK client initialized via `new AzureOpenAI()`.",
        ),
        (
            "anthropic",
            re.compile(r"\bnew\s+Anthropic\s*\("),
            ["llm_sdk_detected", "anthropic_sdk"],
            "Anthropic TypeScript/JS SDK client initialized via `new Anthropic()`.",
        ),
        (
            "google_genai",
            re.compile(r"\bnew\s+GoogleGenAI\s*\("),
            ["llm_sdk_detected", "google_genai_sdk"],
            "Google GenAI TypeScript/JS SDK client initialized via `new GoogleGenAI()`.",
        ),
        (
            "aws_bedrock",
            re.compile(r"\bnew\s+BedrockRuntimeClient\s*\("),
            ["llm_sdk_detected", "enterprise_ai_endpoint", "aws_bedrock"],
            "AWS Bedrock Runtime TypeScript/JS SDK client initialized via `new BedrockRuntimeClient()`.",
        ),
    )

    for idx, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("//", "*", "/*")):
            continue

        for provider, pat, base_tags, summary in sdk_patterns:
            if pat.search(stripped):
                window = "\n".join(lines[max(0, idx - 1) : min(len(lines), idx + 8)])
                tags = list(base_tags)
                full_summary = summary
                actual_provider = provider
                has_custom_base = provider in ("openai", "anthropic") and bool(
                    re.search(r"\bbaseURL\s*:|\bbase_url\s*:", window)
                )
                if provider == "openai" and has_custom_base:
                    tags = ["llm_sdk_detected", "openai_compatible_client", "llm_direct_commercial_client"]
                    full_summary = (
                        "OpenAI-compatible TypeScript/JS SDK client initialized via `new OpenAI({ baseURL: ... })` "
                        "(custom endpoint; provider not assumed from SDK alone)."
                    )
                    actual_provider = "openai_compatible"
                elif provider == "anthropic" and has_custom_base:
                    tags = ["llm_sdk_detected", "anthropic_compatible_client", "llm_direct_commercial_client"]
                    full_summary = "Anthropic-compatible TypeScript/JS SDK client initialized via `new Anthropic({ baseURL: ... })`."
                    actual_provider = "anthropic_compatible"
                elif provider in ("openai", "anthropic", "google_genai"):
                    tags.append("llm_direct_commercial_client")
                collector.add(
                    domain="llm_ai_sdk",
                    prefix="LLM",
                    control_tags=tags,
                    summary=full_summary,
                    signal="positive" if provider in ("azure_openai", "aws_bedrock") else "info",
                    file_path=rel_path,
                    line_start=idx,
                    line_end=min(len(lines), idx + 2),
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"provider": actual_provider, "language": "ts_js", "custom_base_url": has_custom_base},
                )

        # Inference calls with explicit store: false / store: true
        if re.search(r"\.(?:responses|completions|messages)\.(?:create)\s*\(", stripped):
            window = "\n".join(lines[max(0, idx - 1) : min(len(lines), idx + 10)])
            if re.search(r"\bstore\s*:\s*false\b", window):
                collector.add(
                    domain="llm_ai_sdk",
                    prefix="LLM",
                    control_tags=["llm_response_storage_disabled", "llm_inference_call"],
                    summary="Disables response storage API on this TypeScript/JS call (`store: false`).",
                    signal="info",
                    file_path=rel_path,
                    line_start=idx,
                    line_end=min(len(lines), idx + 4),
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"store": False, "language": "ts_js"},
                )
            elif re.search(r"\bstore\s*:\s*true\b", window):
                collector.add(
                    domain="llm_ai_sdk",
                    prefix="LLM",
                    control_tags=["llm_data_retention_enabled", "llm_inference_call"],
                    summary="TypeScript/JS LLM inference call explicitly enables upstream payload storage (`store: true`).",
                    signal="warning",
                    file_path=rel_path,
                    line_start=idx,
                    line_end=min(len(lines), idx + 4),
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"store": True, "language": "ts_js"},
                )

        # Direct commercial LLM HTTP endpoint string literals in TS/JS (B-3)
        for lit_m in re.finditer(r"""(['"`])([^'"`\n]+)\1""", stripped):
            hm = _DIRECT_LLM_HOST_RE.search(lit_m.group(2))
            if hm:
                host = hm.group(1).lower()
                key = (f"llm_host:{host}", idx)
                if key not in seen_keys:
                    seen_keys.add(key)
                    collector.add(
                        domain="llm_ai_sdk",
                        prefix="LLM",
                        control_tags=["direct_llm_http_endpoint"],
                        summary=f"Direct commercial LLM HTTP endpoint host `{host}` referenced in TypeScript/JS string literal.",
                        signal="warning",
                        file_path=rel_path,
                        line_start=idx,
                        line_end=idx,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"host": host, "language": "ts_js"},
                    )

        # Dangerous dynamic execution / child_process / vm / execa / shelljs / zx (bound identifiers)
        danger_reason = ""
        if re.search(r"(?<![.\w])eval\s*\(", stripped):
            danger_reason = "Unsafe dynamic execution primitive `eval()` detected in TypeScript/JS."
        elif re.search(r"\bnew\s+Function\s*\(", stripped):
            danger_reason = "Unsafe dynamic code execution `new Function()` detected in TypeScript/JS."
        elif (
            re.search(r"(?<![.\w])Function\s*\(", stripped)
            and not re.match(r"^(?:export\s+)?(?:class|interface|type|function)\s+Function\b", stripped)
        ):
            danger_reason = "Unsafe dynamic code execution `Function()` constructor detected in TypeScript/JS."
        elif dyn_import_exec_re.search(stripped):
            dyn_mod = dyn_import_exec_re.search(stripped).group(1)  # type: ignore[union-attr]
            danger_reason = f"Dynamic `import('{dyn_mod}')` of execution-capable module detected in TypeScript/JS."
        else:
            inline_m = inline_req_cp_re.search(stripped)
            if inline_m:
                method = inline_m.group(1)
                if method in ("exec", "execSync", "execFileSync"):
                    danger_reason = f"Shell command execution `require('child_process').{method}()` detected in TypeScript/JS."
                else:
                    win = "\n".join(lines[max(0, idx - 1) : min(len(lines), idx + 5)])
                    if re.search(r"\bshell\s*:\s*true\b", win) or js_shell_argv_re.search(win):
                        danger_reason = f"Child process `require('child_process').{method}()` shell execution detected in TypeScript/JS."
            elif ns_exec_re and ns_exec_re.search(stripped):
                danger_reason = "Child process shell execution (`<child_process>.exec/execSync`) detected in TypeScript/JS."
            elif direct_sync_re and direct_sync_re.search(stripped):
                danger_reason = "Synchronous child process execution (`execSync`/`execFileSync`) detected in TypeScript/JS."
            elif direct_exec_re and direct_exec_re.search(stripped):
                danger_reason = "Shell command execution `child_process.exec()` (or promisified/aliased exec) detected in TypeScript/JS."
            elif (ns_spawn_re and ns_spawn_re.search(stripped)) or (direct_spawn_re and direct_spawn_re.search(stripped)):
                win = "\n".join(lines[max(0, idx - 1) : min(len(lines), idx + 5)])
                if re.search(r"\bshell\s*:\s*true\b", win) or js_shell_argv_re.search(win):
                    danger_reason = "Child process `spawn()` shell execution detected in TypeScript/JS."
            elif (vm_ns_re and vm_ns_re.search(stripped)) or (vm_direct_re and vm_direct_re.search(stripped)) or (vm_script_re and vm_script_re.search(stripped)):
                danger_reason = "Node `vm` dynamic code execution (`runIn*` / `vm.Script`) detected in TypeScript/JS."
            elif execa_cmd_re and execa_cmd_re.search(stripped):
                danger_reason = "Shell command execution via `execa` (`execaCommand`/`$`) detected in TypeScript/JS."
            elif execa_call_re and execa_call_re.search(stripped):
                win = "\n".join(lines[max(0, idx - 1) : min(len(lines), idx + 5)])
                if re.search(r"\bshell\s*:\s*true\b", win) or js_shell_argv_re.search(win):
                    danger_reason = "Shell command execution via `execa(..., { shell: true })` detected in TypeScript/JS."
            elif (shelljs_ns_re and shelljs_ns_re.search(stripped)) or (shelljs_direct_re and shelljs_direct_re.search(stripped)):
                danger_reason = "Shell command execution via `shelljs.exec()` detected in TypeScript/JS."
            elif has_zx_import and re.search(r"(?<![.\w])\$`", stripped):
                danger_reason = "Shell command execution via `zx` tagged template `` $`...` `` detected in TypeScript/JS."

        if danger_reason:
            counters["dangerous_exec"] += 1
            collector.add(
                domain="mcp_agent_tools",
                prefix="RCE",
                control_tags=["dangerous_execution", "rce_surface"],
                summary=danger_reason,
                signal="risk",
                file_path=rel_path,
                line_start=idx,
                line_end=idx,
                file_sha256=file_sha256,
                lines=lines,
                metadata={"language": "ts_js"},
            )

    # 3. Detect MCP tool registrations and structured schema/annotation objects in TS/JS
    has_mcp_import = bool(re.search(r"@modelcontextprotocol/", content))
    reg_lines = [
        idx
        for idx, ln in enumerate(lines, start=1)
        if not ln.strip().startswith(("//", "*", "/*"))
        and re.search(r"\b(?:registerTool|server\.tool|mcp\.tool)\s*\(", ln)
    ]
    schema_or_ann_lines = [
        idx
        for idx, ln in enumerate(lines, start=1)
        if not ln.strip().startswith(("//", "*", "/*"))
        and re.search(r"\b(?:inputSchema|readOnlyHint|destructiveHint)\s*:", ln)
    ]

    def _slice_balanced_call(start_line_idx: int) -> tuple[str, int]:
        """Extract the balanced `(...)` call expression starting at 1-indexed `start_line_idx`."""
        first_line = lines[start_line_idx - 1]
        m = re.search(r"\b(?:registerTool|server\.tool|mcp\.tool)\s*\(", first_line)
        if not m:
            return first_line, start_line_idx
        buf: list[str] = []
        depth = 0
        in_str: str | None = None
        started = False
        end_line_idx = start_line_idx
        for l_idx in range(start_line_idx, min(len(lines), start_line_idx + 120) + 1):
            ln = lines[l_idx - 1]
            start_col = m.end() - 1 if l_idx == start_line_idx else 0
            i = start_col
            while i < len(ln):
                ch = ln[i]
                if in_str:
                    if ch == "\\" and i + 1 < len(ln):
                        i += 2
                        continue
                    if ch == in_str:
                        in_str = None
                else:
                    if ch in ("'", '"', "`"):
                        in_str = ch
                    elif ch == "/" and i + 1 < len(ln) and ln[i + 1] == "/":
                        break
                    elif ch == "(":
                        depth += 1
                        started = True
                    elif ch == ")":
                        depth -= 1
                        if started and depth == 0:
                            buf.append(ln[: i + 1])
                            return "\n".join(buf), l_idx
                i += 1
            buf.append(ln)
            end_line_idx = l_idx
        return "\n".join(buf), end_line_idx

    if reg_lines:
        for reg_idx in reg_lines:
            # Slice the exact balanced registerTool(...) call so adjacent tools NEVER bleed annotations
            call_text, call_end_idx = _slice_balanced_call(reg_idx)
            # When a single-tool file defines `const config = { ... }` above `registerTool(name, config, fn)`, include that file header
            window = (
                "\n".join(lines[max(0, reg_idx - 25) : reg_idx - 1]) + "\n" + call_text
                if len(reg_lines) == 1
                else call_text
            )

            has_schema = _has_non_empty_js_input_schema(window)
            ro_m = re.search(r"\breadOnlyHint\s*:\s*(true|false)\b", window)
            destr_m = re.search(r"\bdestructiveHint\s*:\s*(true|false)\b", window)
            ro = (ro_m.group(1) == "true") if ro_m else None
            destr = (destr_m.group(1) == "true") if destr_m else None

            name_m = re.search(r"(?:registerTool|\.tool)\s*\(\s*['\"]([^'\"]+)['\"]", call_text)
            if not name_m:
                name_m = re.search(r"\bconst\s+name\s*=\s*['\"]([^'\"]+)['\"]", window)
            tool_name = name_m.group(1) if name_m else Path(rel_path).stem

            # Skip wrapper re-binding lines like `server.registerTool = ((...) => registerTool(...))`
            if "registerTool.bind(" in lines[reg_idx - 1] or not (has_mcp_import or has_schema or ro is not None or destr is not None):
                continue

            tags = ["mcp_tool_defined"]
            if has_schema:
                tags.append("mcp_input_schema")
            if ro is not None or destr is not None:
                tags.append("mcp_tool_annotations")
            if ro is True:
                tags.append("mcp_readonly_boundary")
            if destr is False:
                tags.append("mcp_non_destructive_declared")
            elif destr is True:
                tags.append("mcp_destructive_tool_declared")

            key = ("ts_mcp", reg_idx)
            if key not in seen_keys:
                seen_keys.add(key)
                collector.add(
                    domain="mcp_agent_tools",
                    prefix="MCP",
                    control_tags=tags,
                    summary=(
                        f"TypeScript/JS MCP tool `{tool_name}` registered "
                        f"(inputSchema={has_schema}, readOnlyHint={ro}, destructiveHint={destr})."
                    ),
                    signal="positive" if destr is not True else "warning",
                    file_path=rel_path,
                    line_start=reg_idx,
                    line_end=min(call_end_idx, reg_idx + 12),
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={
                        "tool_name": tool_name,
                        "readOnlyHint": ro,
                        "destructiveHint": destr,
                        "has_input_schema": has_schema,
                        "language": "ts_js",
                    },
                )
    elif has_mcp_import and schema_or_ann_lines:
        # Standalone MCP tool config module (exports tool definition object without registerTool in same file)
        first_idx = schema_or_ann_lines[0]
        window = "\n".join(lines[max(0, first_idx - 5) : min(len(lines), first_idx + 20)])
        has_schema = _has_non_empty_js_input_schema(window)
        ro_m = re.search(r"\breadOnlyHint\s*:\s*(true|false)\b", window)
        destr_m = re.search(r"\bdestructiveHint\s*:\s*(true|false)\b", window)
        ro = (ro_m.group(1) == "true") if ro_m else None
        destr = (destr_m.group(1) == "true") if destr_m else None
        tags = ["mcp_tool_defined"]
        if has_schema:
            tags.append("mcp_input_schema")
        if ro is not None or destr is not None:
            tags.append("mcp_tool_annotations")
        if ro is True:
            tags.append("mcp_readonly_boundary")
        if destr is False:
            tags.append("mcp_non_destructive_declared")
        elif destr is True:
            tags.append("mcp_destructive_tool_declared")
        collector.add(
            domain="mcp_agent_tools",
            prefix="MCP",
            control_tags=tags,
            summary=(
                f"TypeScript/JS MCP tool definition in `{rel_path}` "
                f"(inputSchema={has_schema}, readOnlyHint={ro}, destructiveHint={destr})."
            ),
            signal="positive" if destr is not True else "warning",
            file_path=rel_path,
            line_start=first_idx,
            line_end=min(len(lines), first_idx + 6),
            file_sha256=file_sha256,
            lines=lines,
            metadata={"readOnlyHint": ro, "destructiveHint": destr, "has_input_schema": has_schema, "language": "ts_js"},
        )

    if has_exec_module_import and counters["dangerous_exec"] == 0:
        counters["exec_incomplete"] += 1
        collector.add(
            domain="mcp_agent_tools",
            prefix="AST",
            control_tags=["exec_analysis_incomplete"],
            summary=(
                "Execution-capable module (`child_process` / `vm` / `execa` / `shelljs` / `zx`) imported "
                "without statically resolved dangerous call sites; manual review required."
            ),
            signal="warning",
            file_path=rel_path,
            line_start=1,
            line_end=1,
            file_sha256=file_sha256,
            lines=lines,
            metadata={"language": "ts_js"},
        )

    return counters


def _analyze_dockerfile(
    rel_path: str,
    lines: list[str],
    file_sha256: str,
    collector: _FactCollector | _RiskOnlyCollector,
) -> None:
    """Analyze Dockerfile for base image tags/digests, final-stage non-root USER, and healthchecks."""
    from_entries: list[tuple[int, str, bool]] = []  # (line_no, image, is_internal_stage_ref)
    defined_stages: set[str] = set()
    final_stage_users: list[tuple[int, str]] = []

    for idx, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        upper = stripped.upper()
        if upper.startswith("FROM "):
            # Each FROM starts a new stage; reset final_stage_users so only the final stage's USER applies
            final_stage_users = []
            tokens = stripped.split()[1:]
            # Skip leading flags such as --platform=...
            while tokens and tokens[0].startswith("--"):
                tokens.pop(0)
            if not tokens:
                continue
            image = tokens[0]
            is_stage_ref = image.lower() in defined_stages
            from_entries.append((idx, image, is_stage_ref))
            # Record optional `AS <stage_name>` alias for subsequent multi-stage FROM references
            for t_idx in range(1, len(tokens) - 1):
                if tokens[t_idx].upper() == "AS":
                    defined_stages.add(tokens[t_idx + 1].lower())
                    break
        elif upper.startswith("USER "):
            parts = stripped.split()
            if len(parts) >= 2:
                final_stage_users.append((idx, parts[1]))
        elif upper.startswith("HEALTHCHECK "):
            collector.add(
                domain="iac_encryption_infra",
                prefix="INF",
                control_tags=["container_healthcheck"],
                summary="Container HEALTHCHECK directive configured in Dockerfile.",
                signal="positive",
                file_path=rel_path,
                line_start=idx,
                line_end=idx,
                file_sha256=file_sha256,
                lines=lines,
            )

    for idx, image, is_stage_ref in from_entries:
        if is_stage_ref:
            # Internal multi-stage build alias referencing an earlier `AS <stage>` (not an external image)
            continue
        is_scratch = image.lower() == "scratch"
        has_digest = "@sha256:" in image
        # Strip optional @digest, then inspect ONLY the final path segment after '/' so registry ports
        # like `localhost:5000/app` are never misread as version tags.
        image_no_digest = image.split("@", 1)[0]
        last_segment = image_no_digest.rsplit("/", 1)[-1]
        tag_part = last_segment.split(":", 1)[1] if ":" in last_segment else ""
        has_explicit_version_tag = (
            bool(tag_part)
            and tag_part.lower() != "latest"
            and any(ch.isdigit() for ch in tag_part)
        )
        if is_scratch or has_digest:
            collector.add(
                domain="iac_encryption_infra",
                prefix="INF",
                control_tags=["container_image_pinned", "container_image_digest_pinned"],
                summary=(
                    f"Container base image `{image}` is pinned by SHA-256 digest."
                    if has_digest
                    else "Container base image uses minimal `scratch`."
                ),
                signal="positive",
                file_path=rel_path,
                line_start=idx,
                line_end=idx,
                file_sha256=file_sha256,
                lines=lines,
                metadata={"image": image, "pinned_digest": has_digest, "pin_kind": "digest" if has_digest else "scratch"},
            )
        elif has_explicit_version_tag:
            collector.add(
                domain="iac_encryption_infra",
                prefix="INF",
                control_tags=["container_image_pinned", "container_image_version_tag_mutable"],
                summary=f"Container base image `{image}` specifies a version tag (mutable; not pinned by SHA-256 digest).",
                signal="positive",
                file_path=rel_path,
                line_start=idx,
                line_end=idx,
                file_sha256=file_sha256,
                lines=lines,
                metadata={"image": image, "pinned_digest": False, "pin_kind": "version_tag_mutable"},
            )
        else:
            collector.add(
                domain="iac_encryption_infra",
                prefix="INF",
                control_tags=["container_image_unpinned"],
                summary=f"Container base image `{image}` uses floating `:latest`, a flavor-only tag, or omits a version tag/digest.",
                signal="warning",
                file_path=rel_path,
                line_start=idx,
                line_end=idx,
                file_sha256=file_sha256,
                lines=lines,
                metadata={"image": image},
            )

    if final_stage_users:
        final_idx, final_user_raw = final_stage_users[-1]
        final_user = final_user_raw.strip().strip("\"'")
        if "$" in final_user:
            collector.add(
                domain="iac_encryption_infra",
                prefix="INF",
                control_tags=["container_user_unresolved"],
                summary=f"Dockerfile final stage USER directive uses an unresolved variable (`USER {final_user}`).",
                signal="warning",
                file_path=rel_path,
                line_start=final_idx,
                line_end=final_idx,
                file_sha256=file_sha256,
                lines=lines,
                metadata={"user": final_user},
            )
        else:
            user_name_part = final_user.split(":", 1)[0].strip().lower()
            if user_name_part in ("root", "0"):
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="INF",
                    control_tags=["container_runs_as_root"],
                    summary=f"Dockerfile final stage USER directive runs container as root (`USER {final_user}`).",
                    signal="risk",
                    file_path=rel_path,
                    line_start=final_idx,
                    line_end=final_idx,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"user": final_user},
                )
            else:
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="INF",
                    control_tags=["container_non_root"],
                    summary=f"Dockerfile final stage specifies non-root OS user (`USER {final_user}`).",
                    signal="positive",
                    file_path=rel_path,
                    line_start=final_idx,
                    line_end=final_idx,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"user": final_user},
                )
    elif from_entries:
        collector.add(
            domain="iac_encryption_infra",
            prefix="INF",
            control_tags=["container_runs_as_root"],
            summary="Dockerfile final stage does not specify a non-root `USER` directive (defaults to root).",
            signal="risk",
            file_path=rel_path,
            line_start=from_entries[-1][0],
            line_end=len(lines),
            file_sha256=file_sha256,
            lines=lines,
            metadata={"user": "root (implicit)"},
        )


def _strip_hcl_comments(text: str) -> str:
    """Strip HCL #, //, and /* ... */ comments outside quoted strings while preserving line breaks."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_string = False
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue

        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
        elif ch == "#":
            while i < n and text[i] != "\n":
                i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    i += 2
                    break
                if text[i] == "\n":
                    out.append("\n")
                i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _extract_nested_hcl_blocks(body: str, block_keyword: str) -> list[str]:
    """Extract nested HCL sub-blocks such as `ingress { ... }` from a comment-stripped resource body."""
    results: list[str] = []
    pat = re.compile(rf"\b{re.escape(block_keyword)}\s*\{{")
    pos = 0
    while True:
        m = pat.search(body, pos)
        if not m:
            break
        start = m.end()
        depth = 1
        i = start
        n = len(body)
        while i < n and depth > 0:
            if body[i] == "{":
                depth += 1
            elif body[i] == "}":
                depth -= 1
            i += 1
        results.append(body[start : i - 1])
        pos = i
    return results


_ADMIN_DB_PORTS = (
    22,
    3389,
    5432,
    3306,
    27017,
    6379,
    1433,
    1521,
    2375,
    2376,
    5984,
    9200,
    9300,
    11211,
    27018,
)


def _extract_hcl_list_value(text: str, start_idx: int) -> tuple[str, bool]:
    """Extract a `[...]` list literal starting at start_idx, returning (raw_text, closed)."""
    depth = 0
    in_str = False
    i = start_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "[":
                depth += 1
            elif ch == "]":
                depth -= 1
                if depth == 0:
                    return text[start_idx : i + 1], True
        i += 1
    return text[start_idx:], False


def _inspect_ingress_rule(rule_body: str) -> tuple[str, str]:
    """Classify a comment-stripped ingress block as 'risk', 'unresolved', 'non_web_open', or 'ok'."""
    # 1. Check whether cidr_blocks / ipv6_cidr_blocks / from_port / to_port / protocol are literal values.
    for attr in ("cidr_blocks", "ipv6_cidr_blocks"):
        for m in re.finditer(rf"\b{attr}\s*=\s*", rule_body):
            rest_idx = m.end()
            while rest_idx < len(rule_body) and rule_body[rest_idx] in " \t":
                rest_idx += 1
            if rest_idx >= len(rule_body):
                return "unresolved", f"non-literal {attr}"
            if rule_body[rest_idx] == "[":
                raw_list, closed = _extract_hcl_list_value(rule_body, rest_idx)
                if not closed or not re.fullmatch(
                    r'\[\s*(?:"[^"$]*"\s*(?:,\s*"[^"$]*"\s*)*,?\s*)?\]',
                    raw_list,
                    re.DOTALL,
                ):
                    return "unresolved", f"non-literal {attr}"
            else:
                return "unresolved", f"non-literal {attr}"

    for attr in ("from_port", "to_port"):
        for m in re.finditer(rf"\b{attr}\s*=\s*([^\n]+)", rule_body):
            val = m.group(1).strip()
            if not re.fullmatch(r"-?\d+", val):
                return "unresolved", f"non-literal {attr}"

    for attr in ("protocol", "ip_protocol"):
        for m in re.finditer(rf"\b{attr}\s*=\s*([^\n]+)", rule_body):
            val = m.group(1).strip()
            if not re.fullmatch(r'(?:"[^"$]*"|-?\d+)', val):
                return "unresolved", f"non-literal {attr}"

    # 2. Check for open-world CIDRs (0.0.0.0/0 or ::/0)
    has_open_cidr = bool(re.search(r'"(?:0\.0\.0\.0/0|::/0)"', rule_body))
    if not has_open_cidr:
        return "ok", ""

    is_admin_open, admin_detail = _is_ingress_rule_open_to_admin(rule_body)
    if is_admin_open:
        return "risk", admin_detail

    # 3. Any open-world port other than 80 or 443 is flagged as non-web open ingress
    from_m = re.search(r"\bfrom_port\s*=\s*(-?\d+)\b", rule_body)
    to_m = re.search(r"\bto_port\s*=\s*(-?\d+)\b", rule_body)
    if from_m and to_m:
        fp, tp = int(from_m.group(1)), int(to_m.group(1))
        lo, hi = (fp, tp) if fp <= tp else (tp, fp)
        if not ((lo == 80 and hi == 80) or (lo == 443 and hi == 443)):
            return "non_web_open", f"port(s) {lo}-{hi}" if lo != hi else f"port {lo}"
        return "ok", ""
    if from_m or to_m:
        single = int((from_m or to_m).group(1))  # type: ignore[union-attr]
        if single not in (80, 443):
            return "non_web_open", f"port {single}"
        return "ok", ""
    return "unresolved", "open CIDR with unspecified ports"


def _is_ingress_rule_open_to_admin(rule_body: str) -> tuple[bool, str]:
    """Check whether a comment-stripped ingress rule exposes admin/DB ports or all traffic to 0.0.0.0/0 or ::/0."""
    has_open_cidr = bool(re.search(r'"(?:0\.0\.0\.0/0|::/0)"', rule_body))
    if not has_open_cidr:
        return False, ""
    proto_m = re.search(r'\b(?:protocol|ip_protocol)\s*=\s*"([^"]+)"', rule_body, re.IGNORECASE)
    proto = proto_m.group(1).strip().lower() if proto_m else ""
    if proto in ("-1", "all"):
        return True, "all protocols/ports (-1)"
    from_m = re.search(r"\bfrom_port\s*=\s*(-?\d+)\b", rule_body)
    to_m = re.search(r"\bto_port\s*=\s*(-?\d+)\b", rule_body)
    if from_m and to_m:
        fp, tp = int(from_m.group(1)), int(to_m.group(1))
        lo, hi = (fp, tp) if fp <= tp else (tp, fp)
        covered = [p for p in _ADMIN_DB_PORTS if lo <= p <= hi]
        if covered:
            if lo == 0 and hi >= 65535:
                return True, f"ports {lo}-{hi}"
            return True, f"port(s) {','.join(str(p) for p in covered[:3])} (range {lo}-{hi})"
    elif from_m or to_m:
        single = int((from_m or to_m).group(1))  # type: ignore[union-attr]
        if single in _ADMIN_DB_PORTS:
            return True, f"port {single}"
    return False, ""


def _find_tf_blocks(clean_lines: list[str]) -> list[tuple[str, str, int, int, str]]:
    """Lightweight Terraform HCL block splitter over comment-stripped lines returning (type, name, start, end, body)."""
    blocks: list[tuple[str, str, int, int, str]] = []
    header_re = re.compile(r'^\s*resource\s+"([^"]+)"\s+"([^"]+)"\s*\{')
    i = 0
    n = len(clean_lines)
    while i < n:
        m = header_re.match(clean_lines[i])
        if m:
            res_type, res_name = m.group(1), m.group(2)
            start = i + 1
            depth = clean_lines[i].count("{") - clean_lines[i].count("}")
            j = i + 1
            while j < n and depth > 0:
                depth += clean_lines[j].count("{") - clean_lines[j].count("}")
                j += 1
            end = j
            body = "\n".join(clean_lines[i:end])
            blocks.append((res_type, res_name, start, end, body))
            i = end
        else:
            i += 1
    return blocks


def _analyze_terraform_file(
    rel_path: str,
    lines: list[str],
    file_sha256: str,
    collector: _FactCollector | _RiskOnlyCollector,
) -> None:
    """Analyze Terraform HCL files (after stripping comments) for KMS, encryption, TLS, logs, backups, SGs."""
    clean_text = _strip_hcl_comments("\n".join(lines))
    clean_lines = clean_text.splitlines()
    blocks = _find_tf_blocks(clean_lines)

    has_external_sg_rules = any(
        rt in ("aws_security_group_rule", "aws_vpc_security_group_ingress_rule") for rt, _, _, _, _ in blocks
    ) or bool(re.search(r'^\s*module\s+"[^"]*"\s*\{', clean_text, re.MULTILINE))

    for res_type, res_name, start, end, body in blocks:
        # KMS Key & Rotation (KMS key definition alone does NOT prove storage/DB encryption at rest)
        if res_type in ("aws_kms_key", "google_kms_crypto_key", "azurerm_key_vault_key"):
            tags = ["kms_managed_key"]
            rot_enabled = bool(re.search(r"\benable_key_rotation\s*=\s*true\b", body)) or bool(
                re.search(r"\brotation_period\s*=", body)
            )
            summary = f"Cloud KMS key resource `{res_type}.{res_name}` defined."
            if rot_enabled:
                tags.append("kms_key_rotation")
                summary += " `enable_key_rotation = true` (or `rotation_period`) detected."
            else:
                tags.append("kms_key_rotation_disabled")
                summary += " Automatic key rotation is not enabled (`enable_key_rotation = true` missing)."
            collector.add(
                domain="iac_encryption_infra",
                prefix="IAC",
                control_tags=tags,
                summary=summary,
                signal="positive" if rot_enabled else "warning",
                file_path=rel_path,
                line_start=start,
                line_end=end,
                file_sha256=file_sha256,
                lines=lines,
                metadata={"resource": f"{res_type}.{res_name}", "key_rotation": rot_enabled},
                context=0,
            )

        # S3 Encryption at Rest (require aws:kms / aws:kms:dsse or kms_master_key_id for KMS match)
        elif res_type == "aws_s3_bucket_server_side_encryption_configuration":
            algo_m = re.search(r'sse_algorithm\s*=\s*"([^"]+)"', body)
            algo = algo_m.group(1) if algo_m else ""
            has_kms_ref = bool(re.search(r"\bkms_master_key_id\s*=", body))
            is_kms = algo.lower() in ("aws:kms", "aws:kms:dsse") or has_kms_ref
            if is_kms:
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="IAC",
                    control_tags=["encryption_at_rest", "s3_encryption", "s3_encryption_kms"],
                    summary=f"S3 server-side encryption `{res_name}` specifies KMS (`{algo or 'kms_master_key_id'}`).",
                    signal="positive",
                    file_path=rel_path,
                    line_start=start,
                    line_end=end,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"resource": f"{res_type}.{res_name}", "algorithm": algo or "aws:kms", "kms": True},
                    context=0,
                )
            else:
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="IAC",
                    control_tags=["s3_encryption_aes256_no_kms"],
                    summary=(
                        f"S3 server-side encryption `{res_name}` specifies `{algo or 'SSE-S3'}` "
                        "(not KMS-managed keys)."
                    ),
                    signal="info",
                    file_path=rel_path,
                    line_start=start,
                    line_end=end,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"resource": f"{res_type}.{res_name}", "algorithm": algo or "AES256", "kms": False},
                    context=0,
                )

        # AWS Managed DB Encryption & Backups (only resource types that support `storage_encrypted`)
        elif res_type in ("aws_db_instance", "aws_rds_cluster", "aws_docdb_cluster", "aws_neptune_cluster"):
            if re.search(r"\bstorage_encrypted\s*=\s*true\b", body):
                has_kms_key = bool(re.search(r"\b(?:kms_key_id|kms_key_name|encryption_key)\s*=", body))
                db_tags = ["encryption_at_rest", "db_encryption"]
                if has_kms_key:
                    db_tags.append("db_encryption_kms")
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="IAC",
                    control_tags=db_tags,
                    summary=(
                        f"Managed database `{res_type}.{res_name}` sets `storage_encrypted = true` with KMS key reference."
                        if has_kms_key
                        else f"Managed database `{res_type}.{res_name}` sets `storage_encrypted = true` (no explicit KMS key reference)."
                    ),
                    signal="positive" if has_kms_key else "info",
                    file_path=rel_path,
                    line_start=start,
                    line_end=end,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"resource": f"{res_type}.{res_name}", "kms": has_kms_key},
                    context=0,
                )
            else:
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="IAC",
                    control_tags=["db_unencrypted_at_rest"],
                    summary=f"Managed database `{res_type}.{res_name}` does not set `storage_encrypted = true`.",
                    signal="risk",
                    file_path=rel_path,
                    line_start=start,
                    line_end=end,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"resource": f"{res_type}.{res_name}"},
                    context=0,
                )
            bak_m = re.search(r"\bbackup_retention_period\s*=\s*(\d+)\b", body)
            if bak_m and int(bak_m.group(1)) > 0:
                days = int(bak_m.group(1))
                collector.add(
                    domain="logging_monitoring",
                    prefix="BKP",
                    control_tags=["backup_configured"],
                    summary=f"Automated database backups configured on `{res_type}.{res_name}` with {days}-day retention.",
                    signal="positive",
                    file_path=rel_path,
                    line_start=start,
                    line_end=end,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"resource": f"{res_type}.{res_name}", "backup_retention_days": days},
                    context=0,
                )

        # S3 Public Access Block
        elif res_type == "aws_s3_bucket_public_access_block":
            blocks_all = all(
                re.search(rf"\b{flag}\s*=\s*true\b", body)
                for flag in (
                    "block_public_acls",
                    "block_public_policy",
                    "ignore_public_acls",
                    "restrict_public_buckets",
                )
            )
            collector.add(
                domain="iac_encryption_infra",
                prefix="IAC",
                control_tags=["public_access_blocked"] if blocks_all else ["public_access_partial"],
                summary=(
                    f"S3 Public Access Block `{res_name}` enforces all 4 public-access restrictions."
                    if blocks_all
                    else f"S3 Public Access Block `{res_name}` is only partially configured."
                ),
                signal="positive" if blocks_all else "warning",
                file_path=rel_path,
                line_start=start,
                line_end=end,
                file_sha256=file_sha256,
                lines=lines,
                metadata={"resource": f"{res_type}.{res_name}", "blocks_all": blocks_all},
                context=0,
            )

        # S3 Versioning
        elif res_type == "aws_s3_bucket_versioning":
            if re.search(r'\bstatus\s*=\s*"Enabled"', body):
                collector.add(
                    domain="logging_monitoring",
                    prefix="BKP",
                    control_tags=["backup_configured", "versioning_enabled"],
                    summary=f"S3 object versioning enabled on `{res_name}` for point-in-time recovery.",
                    signal="positive",
                    file_path=rel_path,
                    line_start=start,
                    line_end=end,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"resource": f"{res_type}.{res_name}"},
                    context=0,
                )

        # TLS Enforcement on Load Balancers / CloudFront / S3 Bucket Policy
        elif res_type in ("aws_lb_listener", "aws_alb_listener", "aws_cloudfront_distribution", "aws_s3_bucket_policy"):
            tls_m = re.search(
                r'(?:ssl_policy|minimum_protocol_version)\s*=\s*"([^"]*(?:TLS13|TLSv1\.2|TLSv1\.3|TLS-1-2|TLS-1-3)[^"]*)"',
                body,
                re.IGNORECASE,
            )
            secure_transport = "aws:SecureTransport" in body and "false" in body.lower() and "Deny" in body
            if tls_m or secure_transport:
                policy_label = tls_m.group(1) if tls_m else "aws:SecureTransport Deny"
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="TLS",
                    control_tags=["encryption_in_transit", "tls_enforced"],
                    summary=f"Infrastructure TLS policy enforced on `{res_type}.{res_name}` (`{policy_label}`).",
                    signal="positive",
                    file_path=rel_path,
                    line_start=start,
                    line_end=end,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"resource": f"{res_type}.{res_name}", "tls_policy": policy_label},
                    context=0,
                )

        # CloudWatch Log Group / CloudTrail Retention (>= 30 days required for AP-25)
        elif res_type in ("aws_cloudwatch_log_group", "aws_cloudtrail"):
            ret_m = re.search(r"\bretention_in_days\s*=\s*(\d+)\b", body)
            name_m = re.search(r'\bname\s*=\s*"([^"]+)"', body)
            lg_name = name_m.group(1) if name_m else res_name
            if ret_m:
                days = int(ret_m.group(1))
                if days < 30:
                    collector.add(
                        domain="logging_monitoring",
                        prefix="LOG",
                        control_tags=["log_retention_too_short"],
                        summary=(
                            f"Log group `{lg_name}` sets `retention_in_days = {days}` "
                            "(below the 30-day minimum threshold)."
                        ),
                        signal="warning",
                        file_path=rel_path,
                        line_start=start,
                        line_end=end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={
                            "resource": f"{res_type}.{res_name}",
                            "log_group_name": lg_name,
                            "retention_in_days": days,
                        },
                        context=0,
                    )
                else:
                    collector.add(
                        domain="logging_monitoring",
                        prefix="LOG",
                        control_tags=["audit_logging", "log_retention_configured"],
                        summary=f"Log group retention is defined in IaC ({days} days: `{lg_name}`).",
                        signal="positive",
                        file_path=rel_path,
                        line_start=start,
                        line_end=end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={
                            "resource": f"{res_type}.{res_name}",
                            "log_group_name": lg_name,
                            "retention_in_days": days,
                        },
                        context=0,
                    )
            else:
                collector.add(
                    domain="logging_monitoring",
                    prefix="LOG",
                    control_tags=["audit_logging"],
                    summary=f"Log resource `{res_type}.{res_name}` defined in IaC without explicit `retention_in_days`.",
                    signal="info",
                    file_path=rel_path,
                    line_start=start,
                    line_end=end,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"resource": f"{res_type}.{res_name}", "log_group_name": lg_name, "retention_in_days": None},
                    context=0,
                )

        # Security Group Check (per inline ingress block only; egress ignored)
        elif res_type == "aws_security_group":
            ingress_blocks = _extract_nested_hcl_blocks(body, "ingress")
            open_findings: list[str] = []
            unresolved_findings: list[str] = []
            non_web_findings: list[str] = []

            if re.search(r'\bdynamic\s+"ingress"\s*\{', body):
                unresolved_findings.append('dynamic "ingress" block')
            if re.search(r"\bingress\s*=", body):
                unresolved_findings.append("attribute-syntax ingress assignment")

            for ing in ingress_blocks:
                status, detail = _inspect_ingress_rule(ing)
                if status == "risk":
                    open_findings.append(detail)
                elif status == "unresolved":
                    unresolved_findings.append(detail)
                elif status == "non_web_open":
                    non_web_findings.append(detail)

            if open_findings:
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="NET",
                    control_tags=["unrestricted_admin_ingress"],
                    summary=f"Security group `{res_name}` exposes {', '.join(open_findings)} to `0.0.0.0/0` or `::/0`.",
                    signal="risk",
                    file_path=rel_path,
                    line_start=start,
                    line_end=end,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"resource": f"{res_type}.{res_name}", "exposed": open_findings},
                    context=0,
                )
            if unresolved_findings:
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="NET",
                    control_tags=["security_group_unresolved_ingress"],
                    summary=(
                        f"Security group `{res_name}` contains unresolved ingress configuration "
                        f"({', '.join(dict.fromkeys(unresolved_findings))}); cannot statically verify CIDR/port restrictions."
                    ),
                    signal="warning",
                    file_path=rel_path,
                    line_start=start,
                    line_end=end,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"resource": f"{res_type}.{res_name}", "unresolved": unresolved_findings},
                    context=0,
                )
            if non_web_findings:
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="NET",
                    control_tags=["unrestricted_non_web_ingress"],
                    summary=(
                        f"Security group `{res_name}` exposes non-web {', '.join(non_web_findings)} "
                        f"to `0.0.0.0/0` or `::/0`."
                    ),
                    signal="warning",
                    file_path=rel_path,
                    line_start=start,
                    line_end=end,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"resource": f"{res_type}.{res_name}", "exposed": non_web_findings},
                    context=0,
                )
            if (
                not open_findings
                and not unresolved_findings
                and not non_web_findings
                and ingress_blocks
                and not has_external_sg_rules
            ):
                n_ing = len(ingress_blocks)
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="NET",
                    control_tags=["network_sg_restricted"],
                    summary=(
                        f"Checked {n_ing} literal inline ingress block(s) on `{res_name}`: "
                        f"no `0.0.0.0/0` or `::/0` exposure on ports other than 80/443."
                    ),
                    signal="positive",
                    file_path=rel_path,
                    line_start=start,
                    line_end=end,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"resource": f"{res_type}.{res_name}", "ingress_count": n_ing},
                    context=0,
                )

        # Standalone SG ingress rules: detect risks (never emit positive network_sg_restricted)
        elif res_type == "aws_security_group_rule":
            if re.search(r'\btype\s*=\s*"ingress"', body, re.IGNORECASE):
                is_open, detail = _is_ingress_rule_open_to_admin(body)
                if is_open:
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="NET",
                        control_tags=["unrestricted_admin_ingress"],
                        summary=f"Security group rule `{res_name}` exposes {detail} to `0.0.0.0/0` or `::/0`.",
                        signal="risk",
                        file_path=rel_path,
                        line_start=start,
                        line_end=end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"resource": f"{res_type}.{res_name}", "exposed": [detail]},
                        context=0,
                    )

        elif res_type == "aws_vpc_security_group_ingress_rule":
            is_open, detail = _is_ingress_rule_open_to_admin(body)
            if is_open:
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="NET",
                    control_tags=["unrestricted_admin_ingress"],
                    summary=f"VPC security group ingress rule `{res_name}` exposes {detail} to `0.0.0.0/0` or `::/0`.",
                    signal="risk",
                    file_path=rel_path,
                    line_start=start,
                    line_end=end,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"resource": f"{res_type}.{res_name}", "exposed": [detail]},
                    context=0,
                )


def _analyze_json_mcp_file(
    rel_path: str,
    content: str,
    lines: list[str],
    file_sha256: str,
    collector: _FactCollector,
) -> None:
    """Detect MCP tool schemas in JSON configuration files (e.g., mcp.json, tools.json)."""
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return
    if not isinstance(data, dict):
        return
    tools = data.get("tools")
    if not isinstance(tools, list):
        return
    for tool in tools:
        if not isinstance(tool, dict):
            continue
        name = str(tool.get("name", "unnamed_tool"))
        ann = tool.get("annotations") if isinstance(tool.get("annotations"), dict) else {}
        ro = ann.get("readOnlyHint", tool.get("readOnlyHint"))
        destr = ann.get("destructiveHint", tool.get("destructiveHint"))
        schema_obj = tool.get("inputSchema")
        has_schema = isinstance(schema_obj, dict) and len(schema_obj) > 0

        # Find approximate line number of tool name
        line_no = 1
        for idx, line in enumerate(lines, start=1):
            if f'"{name}"' in line:
                line_no = idx
                break

        tags = ["mcp_tool_defined"]
        if has_schema:
            tags.append("mcp_input_schema")
        if ro is not None or destr is not None:
            tags.append("mcp_tool_annotations")
        if ro is True:
            tags.append("mcp_readonly_boundary")
        if destr is False:
            tags.append("mcp_non_destructive_declared")
        elif destr is True:
            tags.append("mcp_destructive_tool_declared")

        collector.add(
            domain="mcp_agent_tools",
            prefix="MCP",
            control_tags=tags,
            summary=(
                f"JSON MCP tool schema `{name}` declares inputSchema={has_schema}, "
                f"readOnlyHint={ro}, destructiveHint={destr}."
            ),
            signal="positive" if destr is not True else "warning",
            file_path=rel_path,
            line_start=line_no,
            line_end=min(len(lines), line_no + 6),
            file_sha256=file_sha256,
            lines=lines,
            metadata={"tool_name": name, "readOnlyHint": ro, "destructiveHint": destr, "has_input_schema": has_schema},
        )


def _extract_subprocessors_from_manifest(
    rel_path: str,
    file_name: str,
    content: str,
    lines: list[str],
    file_sha256: str,
    subprocessors: list[Subprocessor],
    collector: _FactCollector,
) -> None:
    """Extract third-party AI/Cloud/DB/Observability subprocessors from dependency manifests."""
    found_in_file: list[tuple[str, int, tuple[str, str, str]]] = []

    if file_name == "requirements.txt" or (file_name.startswith("requirements") and file_name.endswith(".txt")):
        for idx, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("-"):
                continue
            pkg = re.split(r"[=<>!~\[;\s]", stripped, maxsplit=1)[0].strip().lower()
            if pkg in SUBPROCESSOR_CATALOG:
                found_in_file.append((pkg, idx, SUBPROCESSOR_CATALOG[pkg]))

    elif file_name == "pyproject.toml":
        for idx, raw_line in enumerate(lines, start=1):
            for pkg_name, meta in SUBPROCESSOR_CATALOG.items():
                if re.search(rf'["\']{re.escape(pkg_name)}(?:[=<>!~\[\s"\']|$)', raw_line, re.IGNORECASE):
                    found_in_file.append((pkg_name, idx, meta))

    elif file_name == "package.json":
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            data = {}
        deps: dict[str, Any] = {}
        if isinstance(data, dict):
            for section in ("dependencies", "devDependencies", "peerDependencies"):
                sec = data.get(section)
                if isinstance(sec, dict):
                    deps.update(sec)
        for pkg_name in sorted(deps.keys()):
            low = pkg_name.lower()
            if low in SUBPROCESSOR_CATALOG:
                line_no = 1
                for idx, line in enumerate(lines, start=1):
                    if f'"{pkg_name}"' in line:
                        line_no = idx
                        break
                found_in_file.append((pkg_name, line_no, SUBPROCESSOR_CATALOG[low]))

    if found_in_file:
        vendor_names: list[str] = []
        for pkg, line_no, (vendor, category, role) in found_in_file:
            subprocessors.append(
                Subprocessor(
                    vendor=vendor,
                    category=category,
                    package=pkg,
                    role=role,
                    file_path=rel_path,
                    line_number=line_no,
                    file_sha256=file_sha256,
                )
            )
            if vendor not in vendor_names:
                vendor_names.append(vendor)
        first_line = min(item[1] for item in found_in_file)
        last_line = max(item[1] for item in found_in_file)
        collector.add(
            domain="subprocessors",
            prefix="SUB",
            control_tags=["subprocessors_inventory"],
            summary=(
                f"Dependency manifest `{rel_path}` declares {len(found_in_file)} tracked third-party "
                f"SDKs across {len(vendor_names)} vendors: {', '.join(vendor_names)}."
            ),
            signal="info",
            file_path=rel_path,
            line_start=first_line,
            line_end=last_line,
            file_sha256=file_sha256,
            lines=lines,
            metadata={"vendors": vendor_names, "packages": [item[0] for item in found_in_file]},
            context=1,
        )


_PEM_BEGIN_RE = re.compile(r"-----BEGIN(?: [A-Z0-9]+)* PRIVATE KEY-----")
_PEM_END_RE = re.compile(r"-----END(?: [A-Z0-9]+)* PRIVATE KEY-----")


_UNQUOTED_ENV_CONFIG_SUFFIXES = frozenset(
    {
        ".env",
        ".ini",
        ".cfg",
        ".conf",
        ".properties",
        ".toml",
        ".yaml",
        ".yml",
        ".sh",
        ".bash",
        ".zsh",
    }
)


def _classify_secret_file_kind(rel_path: str) -> tuple[bool, bool]:
    """Return (is_unquoted_config_file, is_dockerfile) for N-1 unquoted env secret gating."""
    p = Path(rel_path)
    fname = p.name
    suffix = p.suffix.lower()
    is_dockerfile = fname == "Dockerfile" or fname.startswith("Dockerfile.") or suffix == ".dockerfile"
    is_config = fname.startswith(".env") or suffix in _UNQUOTED_ENV_CONFIG_SUFFIXES
    return is_config, is_dockerfile


def _scan_hardcoded_secrets(
    rel_path: str,
    content: str,
    lines: list[str],
    file_sha256: str,
    collector: _FactCollector,
    *,
    non_production: bool = False,
) -> int:
    """Detect hardcoded secret patterns and record strictly redacted risk facts."""
    # Ignore example env templates
    if rel_path.endswith(".env.example") or rel_path.endswith(".example"):
        return 0

    hits = 0
    # Check multi-line PEM block first (matches real PEM headers, not regex definitions)
    if _PEM_BEGIN_RE.search(content):
        for idx, line in enumerate(lines, start=1):
            if _PEM_BEGIN_RE.search(line):
                end_idx = idx
                for j in range(idx, len(lines)):
                    if _PEM_END_RE.search(lines[j]):
                        end_idx = j + 1
                        break
                hits += 1
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="SEC",
                    control_tags=["hardcoded_secret_detected"],
                    summary="Hardcoded PEM private key material detected in repository file (omitted from report).",
                    signal="risk",
                    file_path=rel_path,
                    line_start=idx,
                    line_end=end_idx,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"secret_types": ["pem_private_key"], "non_production": non_production},
                    context=0,
                    require_redaction=True,
                    snippet_override="[PEM private key omitted]",
                )
                break

    is_config_file, is_dockerfile = _classify_secret_file_kind(rel_path)

    for idx, line in enumerate(lines, start=1):
        if _PEM_BEGIN_RE.search(line):
            continue
        allow_unquoted = is_config_file or (
            is_dockerfile and bool(re.match(r"^\s*(?:ENV|ARG)\s+", line, re.IGNORECASE))
        )
        matched_pairs = extract_secret_matches(
            line,
            high_confidence_only=non_production,
            allow_unquoted_env=allow_unquoted,
        )
        if not matched_pairs:
            continue
        presigned_pairs = [(n, v) for n, v in matched_pairs if n == "aws_presigned_query_secret"]
        hardcoded_pairs = [(n, v) for n, v in matched_pairs if n != "aws_presigned_query_secret"]
        secret_values = list(dict.fromkeys(val for _, val in matched_pairs))

        if hardcoded_pairs:
            matched_types = list(dict.fromkeys(name for name, _ in hardcoded_pairs))
            hits += 1
            collector.add(
                domain="iac_encryption_infra",
                prefix="SEC",
                control_tags=["hardcoded_secret_detected"],
                summary=(
                    f"Potential hardcoded credential pattern ({', '.join(matched_types)}) detected "
                    f"at `{rel_path}:{idx}` (redacted to ****REDACTED****)."
                ),
                signal="risk",
                file_path=rel_path,
                line_start=idx,
                line_end=idx,
                file_sha256=file_sha256,
                lines=lines,
                metadata={"secret_types": matched_types, "non_production": non_production},
                context=1,
                explicit_secrets=secret_values,
                require_redaction=True,
            )
        elif presigned_pairs:
            collector.add(
                domain="iac_encryption_infra",
                prefix="URL",
                control_tags=["presigned_url_signature"],
                summary=(
                    f"Time-limited presigned URL signature/token detected at `{rel_path}:{idx}` "
                    "(redacted to ****REDACTED****; not classified as a static hardcoded credential)."
                ),
                signal="info",
                file_path=rel_path,
                line_start=idx,
                line_end=idx,
                file_sha256=file_sha256,
                lines=lines,
                metadata={"secret_types": ["presigned_url_signature"], "non_production": non_production},
                context=1,
                explicit_secrets=secret_values,
                require_redaction=True,
            )
    return hits


def scan_repository(
    repo_path: str | Path,
    *,
    trust_git: bool = False,
    exclude_paths: Sequence[str | Path] | None = None,
) -> ScanResult:
    """Deterministically scan a local repository and extract verifiable facts."""
    root = Path(repo_path).resolve()
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"Target repository directory does not exist: {root}")

    excluded_abs_files: set[Path] = set()
    if exclude_paths:
        for ep in exclude_paths:
            try:
                ep_res = Path(ep).resolve()
            except OSError:
                continue
            if ep_res != root and root in ep_res.parents:
                excluded_abs_files.add(ep_res)

    git_commit, git_branch, git_dirty = _get_git_metadata(root, trust_git=trust_git)
    tracked_files: set[str] | None = None
    if trust_git:
        git_entry = root / ".git"
        try:
            gst = os.lstat(git_entry)
            if stat.S_ISDIR(gst.st_mode):
                ls_proc = _run_safe_git(root, ["ls-files", "-z"])
                if ls_proc is not None and ls_proc.returncode == 0:
                    tracked_files = {
                        p for p in ls_proc.stdout.decode("utf-8", errors="replace").split("\x00") if p
                    }
        except OSError:
            pass

    collector = _FactCollector()
    file_hashes: dict[str, str] = {}
    subprocessors: list[Subprocessor] = []
    imported_prod_sdks: dict[str, tuple[tuple[str, ...], str, int, str, list[str]]] = {}

    code_files_scanned: list[tuple[str, str]] = []
    skipped_large_files: list[str] = []
    parse_failed_files: list[str] = []
    binary_files_skipped = 0
    utf16_files_skipped = 0
    skipped_non_regular_files = 0
    total_dangerous_exec = 0
    total_exec_incomplete = 0
    total_hardcoded_secrets = 0
    total_env_secret_reads = 0
    non_production_files_skipped = 0
    untracked_files_count = 0
    max_line_chars = 20_000

    all_files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        clean_dirs: list[str] = []
        for d in sorted(dirnames):
            if d in EXCLUDED_DIRS or d.endswith(".egg-info"):
                continue
            dpath = Path(dirpath) / d
            try:
                dst = os.lstat(dpath)
            except OSError:
                continue
            if stat.S_ISLNK(dst.st_mode) or not stat.S_ISDIR(dst.st_mode):
                skipped_non_regular_files += 1
                continue
            clean_dirs.append(d)
        dirnames[:] = clean_dirs
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if excluded_abs_files and fpath in excluded_abs_files:
                continue
            all_files.append(fpath)

    for fpath in all_files:
        try:
            st = os.lstat(fpath)
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            skipped_non_regular_files += 1
            continue
        if st.st_size > MAX_FILE_BYTES:
            skipped_large_files.append(fpath.relative_to(root).as_posix())
            continue
        try:
            raw = fpath.read_bytes()
        except OSError:
            continue
        if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
            utf16_files_skipped += 1
            continue
        if _is_probably_binary(raw):
            binary_files_skipped += 1
            continue

        rel_path = fpath.relative_to(root).as_posix()
        file_sha256 = _sha256_bytes(raw)
        file_hashes[rel_path] = file_sha256

        # Strip UTF-8 BOM before AST/static analysis; truncate ultra-long lines (>20k chars) for regex safety
        text = raw.decode("utf-8-sig", errors="replace")
        raw_lines = text.splitlines()
        lines = [ln[:max_line_chars] if len(ln) > max_line_chars else ln for ln in raw_lines]
        safe_text = "\n".join(lines) if any(len(ln) > max_line_chars for ln in raw_lines) else text
        fname = fpath.name
        suffix = fpath.suffix.lower()
        is_non_prod = _is_non_production_path(rel_path)
        is_untracked = tracked_files is not None and rel_path not in tracked_files
        if is_untracked:
            untracked_files_count += 1
        exclude_positive = is_non_prod or is_untracked

        # Secret scan across every scanned text file (high-confidence keys only in non-prod paths)
        total_hardcoded_secrets += _scan_hardcoded_secrets(
            rel_path, safe_text, lines, file_sha256, collector, non_production=is_non_prod
        )

        # Jidoka isolation: on non-production paths or untracked/ignored files (--trust-git),
        # suppress positive/info compliance facts while STILL running risk checks.
        active_collector: _FactCollector | _RiskOnlyCollector = (
            _RiskOnlyCollector(collector, non_production=is_non_prod, untracked=is_untracked)
            if exclude_positive
            else collector
        )
        if is_non_prod:
            non_production_files_skipped += 1

        # Python AST analysis
        if suffix == ".py":
            counts = _analyze_python_file(
                rel_path,
                text,
                lines,
                file_sha256,
                active_collector,
                imported_sdks=None if exclude_positive else imported_prod_sdks,
            )
            if counts["parse_failed"]:
                parse_failed_files.append(rel_path)
            else:
                if not exclude_positive:
                    code_files_scanned.append((rel_path, file_sha256))
                    total_env_secret_reads += counts["env_secret_reads"]
            total_dangerous_exec += counts["dangerous_exec"]
            total_exec_incomplete += counts.get("exec_incomplete", 0)

        # TypeScript / JavaScript analysis
        elif suffix in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"):
            counts = _analyze_js_ts_file(
                rel_path,
                text,
                lines,
                file_sha256,
                active_collector,
                imported_sdks=None if exclude_positive else imported_prod_sdks,
            )
            if not exclude_positive:
                code_files_scanned.append((rel_path, file_sha256))
                total_env_secret_reads += counts["env_secret_reads"]
            total_dangerous_exec += counts["dangerous_exec"]
            total_exec_incomplete += counts.get("exec_incomplete", 0)

        # Dockerfile analysis
        elif fname == "Dockerfile" or fname.startswith("Dockerfile.") or suffix == ".dockerfile":
            _analyze_dockerfile(rel_path, lines, file_sha256, active_collector)

        # Terraform analysis
        elif suffix == ".tf":
            _analyze_terraform_file(rel_path, lines, file_sha256, active_collector)

        # JSON MCP / package.json analysis (tracked production only)
        elif not exclude_positive and suffix == ".json":
            if fname == "package.json":
                _extract_subprocessors_from_manifest(
                    rel_path, fname, text, lines, file_sha256, subprocessors, collector
                )
            else:
                _analyze_json_mcp_file(rel_path, text, lines, file_sha256, collector)

        # Python dependency manifests (tracked production only)
        elif not exclude_positive and (
            fname in ("requirements.txt", "pyproject.toml")
            or (fname.startswith("requirements") and fname.endswith(".txt"))
        ):
            _extract_subprocessors_from_manifest(
                rel_path, fname, text, lines, file_sha256, subprocessors, collector
            )

    # Compute deterministic manifest SHA-256 over all scanned file hashes
    manifest_payload = "\n".join(f"{p}:{file_hashes[p]}" for p in sorted(file_hashes.keys()))
    manifest_sha256 = _sha256_text(manifest_payload)

    # Scan-level negative finding (reference only; AP-09 always halts for human review):
    # omitted if any file failed to parse or had incomplete execution analysis
    if (
        len(code_files_scanned) > 0
        and total_dangerous_exec == 0
        and len(parse_failed_files) == 0
        and total_exec_incomplete == 0
    ):
        collector.add(
            domain="mcp_agent_tools",
            prefix="AST",
            control_tags=["no_dangerous_exec_detected"],
            summary=(
                f"No matches found for enumerated dangerous execution patterns "
                f"(parsed {len(code_files_scanned)} files, parse failed 0, languages: Python / JS-TS)."
            ),
            signal="info",
            file_path="",
            line_start=0,
            line_end=0,
            file_sha256=manifest_sha256,
            lines=[],
            metadata={
                "scan_level": True,
                "code_files_audited": len(code_files_scanned),
                "parse_failed_files_count": 0,
                "languages": ["Python", "JS/TS"],
                "manifest_sha256": manifest_sha256,
            },
            context=0,
            snippet_override="",
        )
    elif parse_failed_files:
        preview = ", ".join(parse_failed_files[:5]) + (
            f" (+{len(parse_failed_files) - 5} more)" if len(parse_failed_files) > 5 else ""
        )
        collector.add(
            domain="mcp_agent_tools",
            prefix="AST",
            control_tags=["python_parse_failed"],
            summary=(
                f"{len(parse_failed_files)} Python file(s) failed AST parsing ({preview}); "
                "negative execution check halted."
            ),
            signal="warning",
            file_path="",
            line_start=0,
            line_end=0,
            file_sha256=manifest_sha256,
            lines=[],
            metadata={
                "scan_level": True,
                "parse_failed_files": parse_failed_files[:20],
                "parse_failed_files_count": len(parse_failed_files),
                "manifest_sha256": manifest_sha256,
            },
            context=0,
            snippet_override="",
        )

    # Scan-level secret hygiene fact when env vars are used and zero hardcoded secrets were detected
    if total_hardcoded_secrets == 0 and total_env_secret_reads > 0 and len(code_files_scanned) > 0:
        collector.add(
            domain="iac_encryption_infra",
            prefix="SEC",
            control_tags=["secret_management_env_only"],
            summary=(
                f"No hardcoded credential patterns matched across {len(file_hashes)} scanned files, "
                f"with {total_env_secret_reads} environment/secrets-manager lookups."
                + (
                    f" ({len(skipped_large_files)} file(s) >2 MiB skipped; inspect stats.)"
                    if skipped_large_files
                    else ""
                )
            ),
            signal="positive",
            file_path="",
            line_start=0,
            line_end=0,
            file_sha256=manifest_sha256,
            lines=[],
            metadata={
                "scan_level": True,
                "files_audited": len(file_hashes),
                "env_secret_reads": total_env_secret_reads,
                "skipped_large_files_count": len(skipped_large_files),
                "manifest_sha256": manifest_sha256,
            },
            context=0,
            snippet_override="",
        )

    # Deduplicate subprocessors by (vendor, package, file_path)
    seen_sub: set[tuple[str, str, str]] = set()
    unique_subprocessors: list[Subprocessor] = []
    for sub in subprocessors:
        key = (sub.vendor, sub.package, sub.file_path)
        if key not in seen_sub:
            seen_sub.add(key)
            unique_subprocessors.append(sub)

    # B-3: Warn when production code imports a cataloged SDK not declared in any scanned dependency manifest
    manifest_pkgs = {s.package.lower() for s in unique_subprocessors}
    for sdk_mod in sorted(imported_prod_sdks.keys()):
        accepted_pkgs, sdk_rel_path, sdk_lineno, sdk_sha, sdk_lines = imported_prod_sdks[sdk_mod]
        if not any(pkg.lower() in manifest_pkgs for pkg in accepted_pkgs):
            primary_pkg = accepted_pkgs[0]
            vendor = SUBPROCESSOR_CATALOG.get(primary_pkg, (sdk_mod, "Third-Party SDK", ""))[0]
            collector.add(
                domain="subprocessors",
                prefix="SUB",
                control_tags=["sdk_imported_not_in_manifest"],
                summary=(
                    f"Cataloged SDK `{sdk_mod}` ({vendor}) is imported in production code "
                    f"but not declared in any scanned dependency manifest."
                ),
                signal="warning",
                file_path=sdk_rel_path,
                line_start=sdk_lineno,
                line_end=sdk_lineno,
                file_sha256=sdk_sha,
                lines=sdk_lines,
                metadata={"sdk": sdk_mod, "vendor": vendor, "expected_packages": list(accepted_pkgs)},
            )

    facts_by_domain: dict[str, int] = {}
    for f in collector.facts:
        facts_by_domain[f.domain] = facts_by_domain.get(f.domain, 0) + 1

    return ScanResult(
        schema_version="2.0.0",
        tool={
            "name": "aegis-prep",
            "version": __version__,
            "mode": "deterministic_static_analysis",
            "source_snippets_embedded": False,
        },
        scanned_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        repository={
            "name": root.name,
            "git_commit": git_commit,
            "git_branch": git_branch,
            "git_dirty": git_dirty,
            "git_trusted": trust_git,
            "files_scanned": len(file_hashes),
            "manifest_sha256": manifest_sha256,
        },
        file_hashes=file_hashes,
        subprocessors=unique_subprocessors,
        facts=collector.facts,
        stats={
            "total_facts": len(collector.facts),
            "facts_by_domain": facts_by_domain,
            "subprocessors_count": len(unique_subprocessors),
            "total_redactions_applied": collector.total_redactions,
            "hardcoded_secrets_detected": total_hardcoded_secrets,
            "dangerous_exec_detected": total_dangerous_exec,
            "non_production_files_skipped": non_production_files_skipped,
            "untracked_files_count": untracked_files_count,
            "skipped_large_files_count": len(skipped_large_files),
            "skipped_large_files": skipped_large_files[:20],
            "binary_files_skipped_count": binary_files_skipped,
            "skipped_utf16_files_count": utf16_files_skipped,
            "skipped_non_regular_files_count": skipped_non_regular_files,
            "parse_failed_files_count": len(parse_failed_files),
            "parse_failed_files": parse_failed_files[:20],
        },
    )
