"""Deterministic static fact extractor for local Git repositories.

Local-only, snippet-free by default: operates 100% locally on disk, produces structured AST/IaC/manifest
facts with SHA-256 file hashes and line numbers, and masks known secret patterns in optional snippets.
"""

from __future__ import annotations

import ast
import hashlib
import ipaddress
import json
import os
import re
import stat
import subprocess
import tomllib
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

from aegis_prep import __version__
from aegis_prep.models import Fact, ScanResult, Subprocessor
from aegis_prep.redactor import (
    REDACTED_TOKEN,
    _is_placeholder as _redactor_is_placeholder,
    detect_high_confidence_secret_matches,
    detect_secret_matches,
    extract_secret_matches,
    find_pem_private_key_lines,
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
# (to prevent test fixtures, examples, benchmarks, vendor trees, or docs from earning false PATTERN_FOUND verdicts).
# Note: `scripts/`, `tools/`, `templates/`, `out/`, and `sandbox/` are intentionally treated as production code (see KNOWN_LIMITATIONS.md).
NON_PRODUCTION_DIRS: frozenset[str] = frozenset(
    {
        "tests",
        "test",
        "__tests__",
        "integration_tests",
        "unit_tests",
        "testing",
        "test_utils",
        "test-utils",
        "testdata",
        "spec",
        "specs",
        "e2e",
        "cypress",
        "playwright",
        ".storybook",
        "examples",
        "example",
        "samples",
        "sample",
        "demo",
        "demos",
        "tutorials",
        "cookbook",
        "notebooks",
        "playground",
        "poc",
        "quickstart",
        "docs",
        "doc",
        "evals",
        "eval",
        "benchmarks",
        "benchmark",
        "mocks",
        "mock",
        "__mocks__",
        "stubs",
        "snapshots",
        "__snapshots__",
        "fixtures",
        "fixture",
        "__fixtures__",
        "vendor",
        "third_party",
        "site-packages",
        "bower_components",
        "virtualenv",
        ".agents",
    }
)

_NON_PROD_FILE_RE = re.compile(
    r"(?:^test_.*\.py$|^tests?\.py$|_tests?\.py$|^conftest\.py$"
    r"|\.(?:test|spec)\.(?:ts|tsx|js|jsx|mjs|cjs)$"
    r"|\.(?:stories|e2e|cy|mock|fixture|bench)\.[^.]+$"
    r"|\.d\.ts$|\.(?:md|mdx|rst)$)",
    re.IGNORECASE,
)


def _is_non_production_path(rel_path: str) -> bool:
    """Return True if `rel_path` belongs to tests, examples, docs, benchmarks, vendor trees, or fixtures."""
    parts = [p.lower() for p in rel_path.split("/") if p]
    if not parts:
        return False
    # Check directory segments (all except basename)
    for seg in parts[:-1]:
        if seg in NON_PRODUCTION_DIRS or seg.startswith(".venv"):
            return True
    basename = parts[-1]
    return bool(_NON_PROD_FILE_RE.search(basename))


def _is_dockerfile_name(fname: str) -> bool:
    """Case-insensitive Dockerfile / Containerfile filename matcher (A-4)."""
    low = fname.lower()
    return (
        low in ("dockerfile", "containerfile")
        or low.startswith(("dockerfile.", "dockerfile-", "dockerfile_", "containerfile.", "containerfile-", "containerfile_"))
        or low.endswith((".dockerfile", ".containerfile"))
    )

MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB guard

# Known third-party subprocessor package catalog (normalized lowercase package prefix/name)
SUBPROCESSOR_CATALOG: dict[str, tuple[str, str, str]] = {
    "openai": ("OpenAI", "AI / LLM Provider", "LLM inference API SDK"),
    "anthropic": ("Anthropic", "AI / LLM Provider", "Claude LLM inference API SDK"),
    "@anthropic-ai/sdk": ("Anthropic", "AI / LLM Provider", "Claude TypeScript/JS SDK"),
    "google-genai": ("Google Cloud / Gemini", "AI / LLM Provider", "Google GenAI / Vertex AI SDK"),
    "@google/genai": ("Google Cloud / Gemini", "AI / LLM Provider", "Google GenAI JS SDK"),
    "@google/generative-ai": ("Google Cloud / Gemini", "AI / LLM Provider", "Google Generative AI JS SDK"),
    "google-cloud-aiplatform": ("Google Cloud Vertex AI", "AI / Cloud Platform", "Enterprise Vertex AI SDK"),
    "vertexai": ("Google Cloud Vertex AI", "AI / Cloud Platform", "Enterprise Vertex AI SDK"),
    "boto3": ("Amazon Web Services (AWS)", "Cloud Infrastructure / Bedrock", "AWS SDK (S3/KMS/Bedrock/IAM)"),
    "botocore": ("Amazon Web Services (AWS)", "Cloud Infrastructure", "AWS core SDK"),
    "@aws-sdk/client-bedrock-runtime": ("Amazon Web Services (AWS)", "AI / Cloud Platform", "AWS Bedrock runtime SDK"),
    "@aws-sdk/client-s3": ("Amazon Web Services (AWS)", "Cloud Infrastructure", "AWS S3 SDK"),
    "azure-ai-inference": ("Microsoft Azure", "AI / Cloud Platform", "Azure AI inference SDK"),
    "cohere": ("Cohere", "AI / LLM Provider", "Cohere LLM SDK"),
    "cohere-ai": ("Cohere", "AI / LLM Provider", "Cohere TypeScript/JS SDK"),
    "mistralai": ("Mistral AI", "AI / LLM Provider", "Mistral LLM SDK"),
    "@mistralai/mistralai": ("Mistral AI", "AI / LLM Provider", "Mistral TypeScript/JS SDK"),
    "psycopg2": ("PostgreSQL", "Database Driver", "PostgreSQL database adapter"),
    "psycopg2-binary": ("PostgreSQL", "Database Driver", "PostgreSQL database adapter"),
    "psycopg": ("PostgreSQL", "Database Driver", "PostgreSQL database adapter"),
    "asyncpg": ("PostgreSQL", "Database Driver", "Async PostgreSQL database adapter"),
    "pymongo": ("MongoDB", "Database", "MongoDB database driver"),
    "redis": ("Redis", "Cache / Data Store", "Redis client"),
    "pinecone": ("Pinecone", "Vector Database", "Managed vector database SDK"),
    "pinecone-client": ("Pinecone", "Vector Database", "Managed vector database SDK"),
    "@pinecone-database/pinecone": ("Pinecone", "Vector Database", "Pinecone TypeScript/JS SDK"),
    "qdrant-client": ("Qdrant", "Vector Database", "Vector database client"),
    "weaviate-client": ("Weaviate", "Vector Database", "Vector database client"),
    "supabase": ("Supabase", "Database & Auth", "Supabase client SDK"),
    "@supabase/supabase-js": ("Supabase", "Database & Auth", "Supabase JS SDK"),
    "stripe": ("Stripe", "Payments", "Stripe billing & payments SDK"),
    "sentry-sdk": ("Sentry", "Observability / Error Tracking", "Application error telemetry"),
    "@sentry/node": ("Sentry", "Observability / Error Tracking", "Node.js error telemetry"),
    "@sentry/nextjs": ("Sentry", "Observability / Error Tracking", "Next.js error telemetry"),
    "ddtrace": ("Datadog", "Observability / APM", "Datadog APM tracing"),
    "dd-trace": ("Datadog", "Observability / APM", "Datadog Node.js APM tracing"),
    "datadog": ("Datadog", "Observability / Monitoring", "Datadog monitoring SDK"),
    "auth0-python": ("Auth0 / Okta", "Identity Provider", "Authentication SDK"),
    "clerk-backend-api": ("Clerk", "Identity Provider", "Authentication & user management"),
    "sendgrid": ("Twilio SendGrid", "Transactional Email", "Email delivery API"),
    "@sendgrid/mail": ("Twilio SendGrid", "Transactional Email", "SendGrid Node.js mail SDK"),
    "resend": ("Resend", "Transactional Email", "Email delivery API"),
    "@vercel/analytics": ("Vercel", "Hosting & Web Analytics", "Frontend telemetry"),
    "posthog": ("PostHog", "Product Analytics", "Product analytics SDK"),
    "posthog-node": ("PostHog", "Product Analytics", "PostHog Node.js SDK"),
    "langsmith": ("LangChain / LangSmith", "AI Observability", "LLM tracing & evaluation"),
    "langchain-openai": ("OpenAI", "AI / LLM Provider", "LangChain OpenAI LLM integration"),
    "@langchain/openai": ("OpenAI", "AI / LLM Provider", "LangChain.js OpenAI integration"),
    "langchain-anthropic": ("Anthropic", "AI / LLM Provider", "LangChain Anthropic Claude integration"),
    "langchain-google-genai": ("Google Cloud / Gemini", "AI / LLM Provider", "LangChain Google Gemini integration"),
    "langchain-google-vertexai": ("Google Cloud Vertex AI", "AI / Cloud Platform", "LangChain Vertex AI integration"),
    "langchain-aws": ("Amazon Web Services (AWS)", "AI / Cloud Platform", "LangChain AWS Bedrock integration"),
    "langchain-cohere": ("Cohere", "AI / LLM Provider", "LangChain Cohere integration"),
    "langchain-mistralai": ("Mistral AI", "AI / LLM Provider", "LangChain Mistral AI integration"),
    "litellm": ("LiteLLM", "AI Gateway / LLM Router", "Multi-provider LLM proxy & router SDK"),
    "groq": ("Groq", "AI / LLM Provider", "Groq LLM inference SDK"),
    "groq-sdk": ("Groq", "AI / LLM Provider", "Groq TypeScript/JS SDK"),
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


def _sanitize_utf8(text: str) -> str:
    """Escape any lone surrogates so UTF-8 encoding never raises UnicodeEncodeError (A-5)."""
    try:
        text.encode("utf-8")
        return text
    except UnicodeEncodeError:
        return text.encode("utf-8", errors="backslashreplace").decode("utf-8", errors="replace")


def _normalize_pkg_name(name: str) -> str:
    low = name.strip().lower()
    if low.startswith("@"):
        return low
    return re.sub(r"[-_.]+", "-", low)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(_sanitize_utf8(text).encode("utf-8")).hexdigest()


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


def _redact_metadata(value: Any) -> tuple[Any, int]:
    """Recursively redact recognized secrets in metadata string values (S-7)."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        total = 0
        out_dict: dict[Any, Any] = {}
        for k, v in value.items():
            clean_v, cnt = _redact_metadata(v)
            total += cnt
            out_dict[k] = clean_v
        return out_dict, total
    if isinstance(value, list):
        total = 0
        out_list: list[Any] = []
        for item in value:
            clean_item, cnt = _redact_metadata(item)
            total += cnt
            out_list.append(clean_item)
        return out_list, total
    if isinstance(value, tuple):
        total = 0
        out_items: list[Any] = []
        for item in value:
            clean_item, cnt = _redact_metadata(item)
            total += cnt
            out_items.append(clean_item)
        return tuple(out_items), total
    return value, 0


def _extract_snippet(
    lines: list[str],
    line_start: int,
    line_end: int,
    context: int = 2,
    *,
    explicit_secrets: list[str] | None = None,
    pem_lines: set[int] | None = None,
    is_config_file: bool = False,
) -> tuple[str, int]:
    """Extract a 1-indexed line range with small context window, omitting PEM key lines and redacting raw lines BEFORE numbering."""
    idx_start = max(0, line_start - 1 - context)
    idx_end = min(len(lines), line_end + context)
    resolved_pem_lines = pem_lines if pem_lines is not None else find_pem_private_key_lines(lines)

    # First omit any file-level PEM private key lines (S-8), then redact remaining raw lines via two-layer redaction (D13 / A-10)
    redacted_lines: list[str] = []
    total_redactions = 0
    for abs_idx in range(idx_start, idx_end):
        if abs_idx in resolved_pem_lines:
            redacted_lines.append("[PEM private key omitted]")
            total_redactions += 1
            continue
        raw_line = lines[abs_idx]
        clean_line, cnt = redact_snippet_line(raw_line, is_config_file=is_config_file)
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
        self._pem_cache_id: int | None = None
        self._pem_cache_lines: set[int] = set()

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
        safe_metadata, meta_redactions = _redact_metadata(metadata or {})
        if snippet_override is not None:
            redacted_snippet = snippet_override
            snippet_redactions = 1 if require_redaction else 0
        else:
            lines_id = id(lines)
            if self._pem_cache_id != lines_id:
                self._pem_cache_id = lines_id
                self._pem_cache_lines = find_pem_private_key_lines(lines)
            redacted_snippet, snippet_redactions = _extract_snippet(
                lines,
                line_start,
                line_end,
                context=context,
                explicit_secrets=explicit_secrets,
                pem_lines=self._pem_cache_lines,
                is_config_file=_classify_secret_file_kind(file_path)[0],
            )
        redactions = summary_redactions + meta_redactions + snippet_redactions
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
            metadata=safe_metadata,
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


_UNRESOLVED = object()
_HSTS_MAX_AGE_RE = re.compile(r"(?i)\bmax-age\s*=\s*([1-9]\d*)\b")
_SECRET_ENV_TAIL_WORDS: frozenset[str] = frozenset(
    {
        "KEY",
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
        "AUTH",
    }
)
_RBAC_NEGATION_PREFIXES: tuple[str, ...] = (
    "disable_",
    "skip_",
    "bypass_",
    "no_",
    "without_",
    "ignore_",
)
_AUTHZ_LIB_PREFIXES: tuple[str, ...] = (
    "fastapi_permissions",
    "casbin",
    "oso",
    "flask_principal",
    "flask_security",
    "django.contrib.auth",
    "rest_framework.permissions",
    "starlette.authentication",
    "authlib",
    "permit",
    "cerbos",
    "guardian",
    "rules",
    "rbac",
    "accesscontrol",
    "permissions",
)


def _is_secret_env_var_name(name: str) -> bool:
    """Word-boundary check (S-3): last underscore/hyphen segment must be a secret noun (not MAX_TOKENS/KEYBOARD_LAYOUT)."""
    parts = [p for p in re.split(r"[_-]+", name.strip().upper()) if p]
    return bool(parts) and parts[-1] in _SECRET_ENV_TAIL_WORDS


def _is_fallback_placeholder(value: str) -> bool:
    stripped = value.strip()
    if not stripped:
        return True
    if stripped.startswith("<") and stripped.endswith(">"):
        return True
    return _redactor_is_placeholder(stripped, pattern_name="quoted_secret_assignment")


def _is_trivial_py_body(body: list[ast.stmt]) -> bool:
    """Return True if a function/class body is effectively empty, `pass`, `...`, `return`, `return None`, or `return True`."""
    stmts = list(body)
    if (
        stmts
        and isinstance(stmts[0], ast.Expr)
        and isinstance(stmts[0].value, ast.Constant)
        and isinstance(stmts[0].value.value, str)
    ):
        stmts = stmts[1:]
    if not stmts:
        return True
    if len(stmts) == 1:
        only = stmts[0]
        if isinstance(only, ast.Pass):
            return True
        if isinstance(only, ast.Expr) and isinstance(only.value, ast.Constant) and only.value.value is Ellipsis:
            return True
        if isinstance(only, ast.Return):
            if only.value is None:
                return True
            if isinstance(only.value, ast.Constant) and only.value.value in (None, True):
                return True
    return False


def _eval_py_const(node: ast.AST | None, const_map: dict[str, Any]) -> Any:
    """Resolve literals, module constants, tuples/lists/sets, dicts, and dict(...) calls; returns _UNRESOLVED otherwise."""
    if node is None:
        return _UNRESOLVED
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        return const_map.get(node.id, _UNRESOLVED)
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        items: list[Any] = []
        for el in node.elts:
            val = _eval_py_const(el, const_map)
            if val is _UNRESOLVED:
                return _UNRESOLVED
            items.append(val)
        return tuple(items) if isinstance(node, ast.Tuple) else items
    if isinstance(node, ast.Dict):
        out: dict[Any, Any] = {}
        for k_node, v_node in zip(node.keys, node.values):
            if k_node is None:
                return _UNRESOLVED
            kv = _eval_py_const(k_node, const_map)
            vv = _eval_py_const(v_node, const_map)
            if kv is _UNRESOLVED or vv is _UNRESOLVED:
                return _UNRESOLVED
            out[kv] = vv
        return out
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "dict":
        if node.args:
            return _UNRESOLVED
        out_kw: dict[str, Any] = {}
        for kw in node.keywords:
            if kw.arg is None:
                return _UNRESOLVED
            vv = _eval_py_const(kw.value, const_map)
            if vv is _UNRESOLVED:
                return _UNRESOLVED
            out_kw[kw.arg] = vv
        return out_kw
    return _UNRESOLVED


def _mask_js_comments_and_strings(content: str, *, mask_strings: bool = True) -> str:
    """Linear-time JS/TS comment (and optional string/template) masker preserving newlines for exact line numbers."""
    out: list[str] = []
    i = 0
    n = len(content)
    while i < n:
        ch = content[i]
        nxt = content[i + 1] if i + 1 < n else ""
        # Line comment //
        if ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and content[i] != "\n":
                out.append(" ")
                i += 1
            continue
        # Block comment /* ... */
        if ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n:
                if content[i] == "*" and i + 1 < n and content[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if content[i] == "\n" else " ")
                i += 1
            continue
        # Strings & template literals
        if ch in ('"', "'", "`"):
            quote = ch
            out.append(" " if mask_strings else ch)
            i += 1
            while i < n:
                c = content[i]
                if c == "\\" and i + 1 < n:
                    if mask_strings:
                        out.append(" ")
                        out.append("\n" if content[i + 1] == "\n" else " ")
                    else:
                        out.append(c)
                        out.append(content[i + 1])
                    i += 2
                    continue
                if c == quote:
                    out.append(" " if mask_strings else c)
                    i += 1
                    break
                if c == "\n" and quote != "`":
                    out.append("\n")
                    i += 1
                    break
                out.append("\n" if c == "\n" else (" " if mask_strings else c))
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


_COMMERCIAL_PY_LLM_MODULES: frozenset[str] = frozenset(
    {
        "openai",
        "anthropic",
        "litellm",
        "cohere",
        "groq",
        "mistralai",
        "google.generativeai",
        "langchain_openai",
        "langchain_anthropic",
    }
)
_COMMERCIAL_JS_LLM_PACKAGES: frozenset[str] = frozenset(
    {
        "openai",
        "@anthropic-ai/sdk",
        "@ai-sdk/openai",
        "@langchain/openai",
        "@google/generative-ai",
        "groq-sdk",
        "cohere-ai",
        "@mistralai/mistralai",
    }
)


def _walk_reachable_py_ast(root_node: ast.AST) -> list[ast.AST]:
    """Walk Python AST skipping literal dead `if False:` / `if 0:` / `if None:` branches (A-2)."""
    result: list[ast.AST] = []
    stack: list[ast.AST] = [root_node]
    while stack:
        cur = stack.pop()
        result.append(cur)
        if isinstance(cur, ast.If) and isinstance(cur.test, ast.Constant) and cur.test.value in (False, 0, None):
            # Only walk orelse branch, skip dead body
            stack.append(cur.test)
            for child in reversed(cur.orelse):
                stack.append(child)
            continue
        for child in reversed(list(ast.iter_child_nodes(cur))):
            stack.append(child)
    return result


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
    prod_py_defs: dict[str, bool] | None = None,
) -> dict[str, int]:
    """Deterministic Python AST analyzer with file-level RecursionError/SyntaxError/ValueError guard (R4-5)."""
    try:
        return _analyze_python_file_impl(
            rel_path,
            content,
            lines,
            file_sha256,
            collector,
            imported_sdks=imported_sdks,
            prod_py_defs=prod_py_defs,
        )
    except (SyntaxError, RecursionError, ValueError):
        return {"dangerous_exec": 0, "env_secret_reads": 0, "parse_failed": 1, "exec_incomplete": 0}


def _analyze_python_file_impl(
    rel_path: str,
    content: str,
    lines: list[str],
    file_sha256: str,
    collector: _FactCollector | _RiskOnlyCollector,
    *,
    imported_sdks: dict[str, tuple[tuple[str, ...], str, int, str, list[str]]] | None = None,
    prod_py_defs: dict[str, bool] | None = None,
) -> dict[str, int]:
    """Deterministic Python AST analyzer for LLM SDKs, MCP tools, dangerous exec, and auth."""
    counters = {"dangerous_exec": 0, "env_secret_reads": 0, "parse_failed": 0, "exec_incomplete": 0}
    try:
        tree = ast.parse(content, filename=rel_path)
    except (SyntaxError, RecursionError, ValueError):
        counters["parse_failed"] = 1
        return counters

    imported_modules: set[str] = set()
    alias_map: dict[str, str] = {}
    star_imported_exec_modules: set[str] = set()
    comm_llm_imports: dict[str, list[int]] = {}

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

    reachable_nodes = _walk_reachable_py_ast(tree)

    for node in reachable_nodes:
        if isinstance(node, ast.Import):
            ln_no = getattr(node, "lineno", 1)
            for alias in node.names:
                top_mod = alias.name.split(".")[0]
                imported_modules.add(top_mod)
                imported_modules.add(alias.name)
                _record_py_sdk_import(alias.name, ln_no)
                if alias.asname:
                    alias_map[alias.asname] = alias.name
                # A-2 & R4-3: Commercial LLM SDK import (deduplicated per file + top-level package)
                if alias.name in _COMMERCIAL_PY_LLM_MODULES or top_mod in _COMMERCIAL_PY_LLM_MODULES:
                    comm_pkg = (
                        "google.generativeai"
                        if alias.name == "google.generativeai" or alias.name.startswith("google.generativeai.")
                        else top_mod
                    )
                    comm_llm_imports.setdefault(comm_pkg, []).append(ln_no)
        elif isinstance(node, ast.ImportFrom) and node.module:
            ln_no = getattr(node, "lineno", 1)
            top_mod = node.module.split(".")[0]
            imported_modules.add(top_mod)
            imported_modules.add(node.module)
            _record_py_sdk_import(node.module, ln_no)
            imported_names_from_mod: set[str] = set()
            for alias in node.names:
                imported_names_from_mod.add(alias.name)
                if alias.name == "*":
                    if node.module in _STAR_IMPORT_BINDINGS:
                        star_imported_exec_modules.add(node.module)
                        for fn_name in _STAR_IMPORT_BINDINGS[node.module]:
                            alias_map[fn_name] = f"{node.module}.{fn_name}"
                    continue
                _record_py_sdk_import(f"{node.module}.{alias.name}", ln_no)
                bound = alias.asname or alias.name
                alias_map[bound] = f"{node.module}.{alias.name}"
            # A-2 & R4-3: Commercial LLM SDK import (exception: `from openai import AzureOpenAI / AsyncAzureOpenAI` only)
            is_comm_mod = node.module in _COMMERCIAL_PY_LLM_MODULES or top_mod in _COMMERCIAL_PY_LLM_MODULES
            if is_comm_mod:
                azure_only_openai = node.module == "openai" and imported_names_from_mod <= {
                    "AzureOpenAI",
                    "AsyncAzureOpenAI",
                }
                azure_only_lc = node.module == "langchain_openai" and imported_names_from_mod <= {
                    "AzureChatOpenAI",
                    "AzureOpenAIEmbeddings",
                }
                if not azure_only_openai and not azure_only_lc:
                    comm_pkg = (
                        "google.generativeai"
                        if node.module == "google.generativeai" or node.module.startswith("google.generativeai.")
                        else top_mod
                    )
                    comm_llm_imports.setdefault(comm_pkg, []).append(ln_no)

    for comm_pkg, imp_lines in comm_llm_imports.items():
        unique_lines = sorted(set(imp_lines))
        first_ln = unique_lines[0]
        line_cnt = len(unique_lines)
        cnt_note = f" ({line_cnt} import lines)" if line_cnt > 1 else ""
        collector.add(
            domain="llm_ai_sdk",
            prefix="LLM",
            control_tags=["llm_sdk_detected", "llm_direct_commercial_client"],
            summary=f"Commercial LLM SDK package `{comm_pkg}` imported in production code{cnt_note}.",
            signal="info",
            file_path=rel_path,
            line_start=first_ln,
            line_end=first_ln,
            file_sha256=file_sha256,
            lines=lines,
            metadata={"provider": comm_pkg, "import_based": True, "import_line_count": line_cnt},
        )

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

    # Populate module-level constant map (2 passes) for JWT options/algorithms, HSTS values, and verify=False (S-2 / S-3)
    const_map: dict[str, Any] = {}
    for _ in range(2):
        for stmt in tree.body:
            if isinstance(stmt, ast.Assign):
                val = _eval_py_const(stmt.value, const_map)
                if val is not _UNRESOLVED:
                    for t in stmt.targets:
                        if isinstance(t, ast.Name):
                            const_map[t.id] = val
            elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None and isinstance(stmt.target, ast.Name):
                val = _eval_py_const(stmt.value, const_map)
                if val is not _UNRESOLVED:
                    const_map[stmt.target.id] = val

    # Record production function/class definitions & non-trivial body status for cross-file RBAC resolution (S-3)
    if prod_py_defs is not None:
        for n in ast.walk(tree):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                non_triv = not _is_trivial_py_body(n.body)
                if non_triv or n.name not in prod_py_defs:
                    prod_py_defs[n.name] = non_triv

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

    # Walk reachable AST statements/expressions in deterministic line order (skips literal `if False:` dead branches)
    nodes_ordered = sorted(
        (n for n in reachable_nodes if hasattr(n, "lineno")),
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

            # A-12: Dynamic SDK import tracking via importlib.import_module("...") / __import__("...")
            dyn_imp_resolved = _resolve_alias(call_name, alias_map)
            if dyn_imp_resolved in ("importlib.import_module", "__import__", "builtins.__import__") and node.args:
                dyn_mod_lit = _literal_str(node.args[0])
                if dyn_mod_lit:
                    _record_py_sdk_import(dyn_mod_lit, lineno)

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

            elif (
                call_name in ("genai.Client", "google.genai.Client")
                or (
                    _resolve_alias(call_name, alias_map) == "vertexai.init"
                    and "vertexai" in imported_modules
                )
            ):
                resolved_v = _resolve_alias(call_name, alias_map)
                is_vertex = _literal_bool(kw_map.get("vertexai")) is True or resolved_v == "vertexai.init"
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

            # --- MCP / Agent Tool Definitions (A-1) ---
            resolved_mcp_call = _resolve_alias(call_name, alias_map)
            has_mcp_py_import = "mcp" in imported_modules or "fastmcp" in imported_modules
            mcp_kw_present = bool(
                {"annotations", "inputSchema", "input_schema", "readOnlyHint", "destructiveHint", "read_only_hint", "destructive_hint"}
                & set(kw_map.keys())
            )
            is_mcp_tool_call = False
            if call_name in ("ToolAnnotations", "types.ToolAnnotations") or resolved_mcp_call.endswith(".ToolAnnotations"):
                is_mcp_tool_call = has_mcp_py_import or mcp_kw_present
            elif resolved_mcp_call in ("mcp.types.Tool", "fastmcp.types.Tool") or (
                call_name in ("Tool", "types.Tool", "mcp.types.Tool") and has_mcp_py_import
            ):
                # Only treat Tool / types.Tool / aliased mcp.types.Tool as MCP when mcp/fastmcp is imported
                is_mcp_tool_call = has_mcp_py_import
            elif call_name.endswith((".tool", ".add_tool")):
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

            # --- TLS Verification Disabled Detection (S-2) ---
            verify_kw = kw_map.get("verify")
            if verify_kw is not None and _eval_py_const(verify_kw, const_map) is False:
                if (
                    resolved_call.startswith(("requests.", "httpx."))
                    or short_call in ("get", "post", "put", "delete", "patch", "head", "options", "request", "Client", "AsyncClient")
                ):
                    key = ("tls_disabled", lineno)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        collector.add(
                            domain="iac_encryption_infra",
                            prefix="TLS",
                            control_tags=["tls_verification_disabled"],
                            summary=f"TLS certificate verification disabled (`verify=False`) in `{resolved_call or call_name}()`.",
                            signal="risk",
                            file_path=rel_path,
                            line_start=lineno,
                            line_end=end_lineno,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"call": resolved_call or call_name},
                        )
            if resolved_call == "ssl._create_unverified_context":
                key = ("tls_disabled", lineno)
                if key not in seen_keys:
                    seen_keys.add(key)
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="TLS",
                        control_tags=["tls_verification_disabled"],
                        summary="Unverified SSL/TLS context created via `ssl._create_unverified_context()`.",
                        signal="risk",
                        file_path=rel_path,
                        line_start=lineno,
                        line_end=end_lineno,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"call": resolved_call},
                    )

            # --- Authentication & RBAC Detection (S-3) ---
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
                    auto_err_node = kw_map.get("auto_error")
                    auto_err_val = _eval_py_const(auto_err_node, const_map) if auto_err_node is not None else True
                    if auto_err_val is False or auto_err_val == 0:
                        collector.add(
                            domain="auth_access_control",
                            prefix="IAM",
                            control_tags=["auth_scheme_optional_auto_error_false"],
                            summary=f"Auth scheme `{call_name}(auto_error=False)` allows unauthenticated requests by itself.",
                            signal="info",
                            file_path=rel_path,
                            line_start=lineno,
                            line_end=end_lineno,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"mechanism": call_name, "auto_error": False},
                        )
                    elif is_applied_scheme:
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
            elif resolved_call.endswith(".get_unverified_claims") or resolved_call == "get_unverified_claims":
                key = ("auth", lineno)
                if key not in seen_keys:
                    seen_keys.add(key)
                    collector.add(
                        domain="auth_access_control",
                        prefix="IAM",
                        control_tags=["insecure_jwt_verification"],
                        summary=f"Unverified JWT claims extraction via `{resolved_call}()` detected.",
                        signal="risk",
                        file_path=rel_path,
                        line_start=lineno,
                        line_end=end_lineno,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"mechanism": resolved_call, "insecure": True},
                    )
            elif (
                resolved_call in ("jwt.decode", "jose.jwt.decode", "PyJWT.decode", "pyjwt.decode")
                or resolved_call.lower().endswith(".jwt.decode")
            ):
                key = ("auth", lineno)
                if key not in seen_keys:
                    seen_keys.add(key)
                    insecure_jwt = False
                    unresolved_jwt = False

                    verify_arg = kw_map.get("verify")
                    if verify_arg is not None:
                        v_val = _eval_py_const(verify_arg, const_map)
                        if v_val is _UNRESOLVED:
                            unresolved_jwt = True
                        elif v_val is False or v_val == 0:
                            insecure_jwt = True

                    opts_arg = kw_map.get("options")
                    if opts_arg is not None:
                        o_val = _eval_py_const(opts_arg, const_map)
                        if o_val is _UNRESOLVED or not isinstance(o_val, dict):
                            unresolved_jwt = True
                        else:
                            vs = o_val.get("verify_signature", True)
                            if vs is False or vs == 0:
                                insecure_jwt = True

                    algs_arg = kw_map.get("algorithms")
                    if algs_arg is None and len(node.args) >= 3 and isinstance(node.args[2], (ast.List, ast.Tuple, ast.Set)):
                        algs_arg = node.args[2]
                    if algs_arg is not None:
                        a_val = _eval_py_const(algs_arg, const_map)
                        if a_val is _UNRESOLVED:
                            unresolved_jwt = True
                        elif isinstance(a_val, (list, tuple, set)):
                            if any(isinstance(x, str) and x.lower() == "none" for x in a_val):
                                insecure_jwt = True
                        elif isinstance(a_val, str) and a_val.lower() == "none":
                            insecure_jwt = True

                    if insecure_jwt:
                        collector.add(
                            domain="auth_access_control",
                            prefix="IAM",
                            control_tags=["insecure_jwt_verification"],
                            summary=(
                                f"Insecure JWT decoding via `{resolved_call}()` detected "
                                f"(`verify_signature=False`, `verify=False`, or `alg=none`)."
                            ),
                            signal="risk",
                            file_path=rel_path,
                            line_start=lineno,
                            line_end=end_lineno,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"mechanism": resolved_call, "insecure": True},
                        )
                    elif unresolved_jwt:
                        collector.add(
                            domain="auth_access_control",
                            prefix="IAM",
                            control_tags=["jwt_verification_unresolved"],
                            summary=(
                                f"JWT decode call `{resolved_call}()` uses non-literal `options`, `algorithms`, or `verify` "
                                "arguments that could not be statically resolved."
                            ),
                            signal="warning",
                            file_path=rel_path,
                            line_start=lineno,
                            line_end=end_lineno,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"mechanism": resolved_call, "unresolved": True},
                        )
                    else:
                        collector.add(
                            domain="auth_access_control",
                            prefix="IAM",
                            control_tags=["auth_jwt_oauth"],
                            summary=f"JWT signature decoding pattern detected via `{resolved_call}()`.",
                            signal="positive",
                            file_path=rel_path,
                            line_start=lineno,
                            line_end=end_lineno,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"mechanism": resolved_call},
                        )

            if any(tok in low_name for tok in _RBAC_TOKENS) and not short_call.lower().startswith(_RBAC_NEGATION_PREFIXES):
                enc_fn = _enclosing_func_name(node)
                is_self_call = enc_fn is not None and enc_fn.lower() == short_call.lower()
                is_rbac_applied = (
                    id(node) in decorator_node_ids
                    or id(node) in dep_direct_call_ids
                    or (enc_fn is not None and not is_self_call)
                )
                if is_rbac_applied:
                    is_auth_lib = resolved_call.lower().startswith(_AUTHZ_LIB_PREFIXES)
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
                            metadata={"rbac_call": call_name, "rbac_short": short_call, "rbac_auth_lib": is_auth_lib},
                        )
            elif short_call in ("Depends", "Security"):
                for arg in node.args:
                    if isinstance(arg, (ast.Name, ast.Attribute)):
                        arg_name = _get_call_name(arg)
                        arg_short = arg_name.rsplit(".", 1)[-1]
                        if any(tok in arg_name.lower() for tok in _RBAC_TOKENS) and not arg_short.lower().startswith(_RBAC_NEGATION_PREFIXES):
                            arg_resolved = _resolve_alias(arg_name, alias_map)
                            is_auth_lib = arg_resolved.lower().startswith(_AUTHZ_LIB_PREFIXES)
                            rbac_applied_names.add(arg_short.lower())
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
                                    metadata={"rbac_call": arg_name, "rbac_short": arg_short, "rbac_auth_lib": is_auth_lib},
                                )

            # --- TLS / HTTPS Middleware (S-2: must resolve to Starlette/FastAPI HTTPSRedirectMiddleware passed to add_middleware/Middleware) ---
            if (call_name.endswith(".add_middleware") or resolved_call.endswith(".Middleware") or short_call == "Middleware") and node.args:
                mw_resolved = _resolve_alias(_get_call_name(node.args[0]), alias_map)
                if mw_resolved in (
                    "fastapi.middleware.httpsredirect.HTTPSRedirectMiddleware",
                    "starlette.middleware.httpsredirect.HTTPSRedirectMiddleware",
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
                        metadata={"middleware": mw_resolved},
                    )

            # --- Environment-based Secret Loading (S-3: word-boundary names + literal fallback check) ---
            if resolved_call in ("os.getenv", "os.environ.get", "os.environ.setdefault"):
                arg0 = _literal_str(node.args[0]) if node.args else ""
                if arg0 and _is_secret_env_var_name(arg0):
                    default_node = node.args[1] if len(node.args) >= 2 else kw_map.get("default")
                    default_lit = _literal_str(default_node)
                    if default_lit is not None and not _is_fallback_placeholder(default_lit):
                        key = ("env_fallback", lineno, arg0)
                        if key not in seen_keys:
                            seen_keys.add(key)
                            collector.add(
                                domain="iac_encryption_infra",
                                prefix="SEC",
                                control_tags=["env_secret_literal_fallback"],
                                summary=f"Secret environment lookup `{arg0}` includes a non-empty literal fallback value.",
                                signal="warning",
                                file_path=rel_path,
                                line_start=lineno,
                                line_end=end_lineno,
                                file_sha256=file_sha256,
                                lines=lines,
                                metadata={"env_var": arg0},
                                explicit_secrets=[default_lit],
                            )
                    elif resolved_call in ("os.getenv", "os.environ.get"):
                        counters["env_secret_reads"] += 1

        # 1b. Environment-based Secret Loading via os.environ["..."] (Load context only, word-boundary)
        elif isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load):
            base_name = _resolve_alias(_get_call_name(node.value), alias_map)
            if base_name == "os.environ":
                key_lit = _literal_str(node.slice)
                if key_lit and _is_secret_env_var_name(key_lit):
                    counters["env_secret_reads"] += 1

        # 1c. Python `os.getenv("SECRET") or "<literal>"` fallback detection (S-3)
        elif isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or) and len(node.values) >= 2:
            env_var_found = ""
            for val_node in node.values[:-1]:
                if isinstance(val_node, ast.Call):
                    rc = _resolve_alias(_get_call_name(val_node.func), alias_map)
                    if rc in ("os.getenv", "os.environ.get") and val_node.args:
                        k_lit = _literal_str(val_node.args[0])
                        if k_lit and _is_secret_env_var_name(k_lit):
                            env_var_found = k_lit
                            break
                elif isinstance(val_node, ast.Subscript):
                    if _resolve_alias(_get_call_name(val_node.value), alias_map) == "os.environ":
                        k_lit = _literal_str(val_node.slice)
                        if k_lit and _is_secret_env_var_name(k_lit):
                            env_var_found = k_lit
                            break
            if env_var_found:
                for rhs_node in node.values[1:]:
                    rhs_lit = _literal_str(rhs_node)
                    if rhs_lit is not None and not _is_fallback_placeholder(rhs_lit):
                        key = ("env_fallback", lineno, env_var_found)
                        if key not in seen_keys:
                            seen_keys.add(key)
                            collector.add(
                                domain="iac_encryption_infra",
                                prefix="SEC",
                                control_tags=["env_secret_literal_fallback"],
                                summary=f"Secret environment lookup `{env_var_found}` falls back to a non-empty literal via `or`.",
                                signal="warning",
                                file_path=rel_path,
                                line_start=lineno,
                                line_end=end_lineno,
                                file_sha256=file_sha256,
                                lines=lines,
                                metadata={"env_var": env_var_found},
                                explicit_secrets=[rhs_lit],
                            )

        # 1d. ssl.CERT_NONE / ssl.PROTOCOL_TLSv1 / ssl.PROTOCOL_TLSv1_1 references (S-2)
        elif isinstance(node, (ast.Attribute, ast.Name)):
            resolved_ref = _resolve_alias(_get_call_name(node), alias_map)
            if resolved_ref in ("ssl.CERT_NONE", "ssl.PROTOCOL_TLSv1", "ssl.PROTOCOL_TLSv1_1"):
                key = ("tls_disabled", lineno)
                if key not in seen_keys:
                    seen_keys.add(key)
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="TLS",
                        control_tags=["tls_verification_disabled"],
                        summary=f"Insecure SSL/TLS constant `{resolved_ref}` referenced.",
                        signal="risk",
                        file_path=rel_path,
                        line_start=lineno,
                        line_end=end_lineno,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"symbol": resolved_ref},
                    )

        # 2. Analyze Function Definitions (bare RBAC decorators, bare @mcp.tool decorators; unused RBAC defs are info-only)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            has_mcp_py_import = "mcp" in imported_modules or "fastmcp" in imported_modules
            for dec in node.decorator_list:
                if isinstance(dec, ast.Attribute) and dec.attr == "tool":
                    recv_low = _get_call_name(dec.value).lower()
                    if has_mcp_py_import or any(tok in recv_low for tok in ("mcp", "server", "fastmcp")):
                        dec_line = getattr(dec, "lineno", lineno)
                        key = ("mcp_call", dec_line)
                        if key not in seen_keys:
                            seen_keys.add(key)
                            collector.add(
                                domain="mcp_agent_tools",
                                prefix="MCP",
                                control_tags=["mcp_tool_defined"],
                                summary=(
                                    f"Bare MCP tool decorator `@{_get_call_name(dec)}` on `{node.name}` "
                                    "(no explicit inputSchema or readOnlyHint/destructiveHint annotations)."
                                ),
                                signal="positive",
                                file_path=rel_path,
                                line_start=dec_line,
                                line_end=dec_line,
                                file_sha256=file_sha256,
                                lines=lines,
                                metadata={
                                    "tool_name": node.name,
                                    "readOnlyHint": None,
                                    "destructiveHint": None,
                                    "has_input_schema": False,
                                },
                            )
                if isinstance(dec, (ast.Name, ast.Attribute)):
                    dec_name = _get_call_name(dec)
                    dec_short = dec_name.rsplit(".", 1)[-1]
                    if any(tok in dec_name.lower() for tok in _RBAC_TOKENS) and not dec_short.lower().startswith(_RBAC_NEGATION_PREFIXES):
                        dec_resolved = _resolve_alias(dec_name, alias_map)
                        is_auth_lib = dec_resolved.lower().startswith(_AUTHZ_LIB_PREFIXES)
                        rbac_applied_names.add(dec_short.lower())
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
                                metadata={"rbac_call": dec_name, "rbac_short": dec_short, "rbac_auth_lib": is_auth_lib},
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

    # Check HSTS header ONLY on header-setting statements with literal max-age >= 1 (S-2)
    def _is_hsts_key(n: ast.AST | None) -> bool:
        val = _eval_py_const(n, const_map)
        return isinstance(val, str) and val.strip().lower() == "strict-transport-security"

    def _is_valid_hsts_value(n: ast.AST | None) -> bool:
        val = _eval_py_const(n, const_map)
        return isinstance(val, str) and bool(_HSTS_MAX_AGE_RE.search(val))

    hsts_lineno: int | None = None
    for node in nodes_ordered:
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(isinstance(tgt, ast.Subscript) and _is_hsts_key(tgt.slice) for tgt in targets):
                if _is_valid_hsts_value(node.value):
                    hsts_lineno = getattr(node, "lineno", 1)
        elif isinstance(node, ast.Call):
            fn_short = _get_call_name(node.func).rsplit(".", 1)[-1].lower()
            if fn_short in ("setdefault", "set_header", "add", "append", "set") and len(node.args) >= 2:
                if _is_hsts_key(node.args[0]) and _is_valid_hsts_value(node.args[1]):
                    hsts_lineno = getattr(node, "lineno", 1)
        elif isinstance(node, ast.Dict):
            for k_node, v_node in zip(node.keys, node.values):
                if _is_hsts_key(k_node) and _is_valid_hsts_value(v_node):
                    hsts_lineno = getattr(node, "lineno", 1)
                    break
        if hsts_lineno is not None:
            break

    if hsts_lineno is not None:
        collector.add(
            domain="iac_encryption_infra",
            prefix="TLS",
            control_tags=["encryption_in_transit", "tls_enforced", "hsts_header"],
            summary="HTTP Strict-Transport-Security (HSTS) header configured with positive `max-age` directive.",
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
            for m in re.finditer(
                r"""(?:from[ \t]+|require\([ \t]*|\bimport\([ \t]*|\bimport[ \t]+)['"]([^'"]+)['"]""",
                stripped_imp,
            ):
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
    # import { exec, execSync as es, spawn } from "child_process" (bounded {1,500} for A-8 linear time)
    for m in re.finditer(
        r"""\bimport[ \t]{0,32}\{([^}]{1,500})\}[ \t]{0,32}from[ \t]{1,32}['"](?:node:)?child_process['"]""",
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
        r"""\b(?:const|let|var)[ \t]{0,32}\{([^}]{1,500})\}[ \t]{0,32}=[ \t]{0,32}require\([ \t]{0,16}['"](?:node:)?child_process['"][ \t]{0,16}\)""",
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
            rf"""\b(?:const|let|var)[ \t]{{0,32}}\{{([^}}]{{1,500}})\}}[ \t]{{0,32}}=[ \t]{{0,32}}(?:{cp_ns_alt})\b""",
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
            rf"""\b(?:const|let|var)[ \t]{{1,32}}([A-Za-z_$][\w$]*)[ \t]{{0,32}}=[ \t]{{0,32}}(?:{cp_ns_alt})\.(exec|execSync|execFileSync|spawn|spawnSync|execFile)\b""",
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
        r"""\b(?:const|let|var)[ \t]{1,32}([A-Za-z_$][\w$]*)[ \t]{0,32}=[ \t]{0,32}(?:[A-Za-z_$][\w$]*\.)?promisify\([ \t]{0,16}([A-Za-z_$][\w$.]*)[ \t]{0,16}\)""",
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
        r"""\bimport[ \t]{1,32}(?:\*[ \t]{1,16}as[ \t]{1,16})?([A-Za-z_$][\w$]*)[ \t]{1,32}from[ \t]{1,32}['"](?:node:)?vm['"]""",
        content,
    ):
        vm_namespaces.add(m.group(1))
        has_exec_module_import = True
    for m in re.finditer(
        r"""\b(?:const|let|var)[ \t]{1,32}([A-Za-z_$][\w$]*)[ \t]{0,32}=[ \t]{0,32}require\([ \t]{0,16}['"](?:node:)?vm['"][ \t]{0,16}\)""",
        content,
    ):
        vm_namespaces.add(m.group(1))
        has_exec_module_import = True
    for m in re.finditer(
        r"""\bimport[ \t]{0,32}\{([^}]{1,500})\}[ \t]{0,32}from[ \t]{1,32}['"](?:node:)?vm['"]""",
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
        r"""\b(?:const|let|var)[ \t]{0,32}\{([^}]{1,500})\}[ \t]{0,32}=[ \t]{0,32}require\([ \t]{0,16}['"](?:node:)?vm['"][ \t]{0,16}\)""",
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
        r"""\bimport[ \t]{1,32}(?:\*[ \t]{1,16}as[ \t]{1,16})?([A-Za-z_$][\w$]*)[ \t]{1,32}from[ \t]{1,32}['"]execa['"]""",
        content,
    ):
        execa_idents.add(m.group(1))
        has_exec_module_import = True
    for m in re.finditer(
        r"""\b(?:const|let|var)[ \t]{1,32}([A-Za-z_$][\w$]*)[ \t]{0,32}=[ \t]{0,32}require\([ \t]{0,16}['"]execa['"][ \t]{0,16}\)""",
        content,
    ):
        execa_idents.add(m.group(1))
        has_exec_module_import = True
    for m in re.finditer(
        r"""\bimport[ \t]{0,32}\{([^}]{1,500})\}[ \t]{0,32}from[ \t]{1,32}['"]execa['"]""",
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
        r"""\b(?:const|let|var)[ \t]{0,32}\{([^}]{1,500})\}[ \t]{0,32}=[ \t]{0,32}require\([ \t]{0,16}['"]execa['"][ \t]{0,16}\)""",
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
        r"""\bimport[ \t]{1,32}(?:\*[ \t]{1,16}as[ \t]{1,16})?([A-Za-z_$][\w$]*)[ \t]{1,32}from[ \t]{1,32}['"]shelljs['"]""",
        content,
    ):
        shelljs_namespaces.add(m.group(1))
        has_exec_module_import = True
    for m in re.finditer(
        r"""\b(?:const|let|var)[ \t]{1,32}([A-Za-z_$][\w$]*)[ \t]{0,32}=[ \t]{0,32}require\([ \t]{0,16}['"]shelljs['"][ \t]{0,16}\)""",
        content,
    ):
        shelljs_namespaces.add(m.group(1))
        has_exec_module_import = True
    for m in re.finditer(
        r"""\bimport[ \t]{0,32}\{([^}]{1,500})\}[ \t]{0,32}from[ \t]{1,32}['"]shelljs['"]""",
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

    # 1. Count process.env secret lookups on comment- and string-stripped code (S-3), and detect literal fallbacks
    code_no_comments_no_strings = _mask_js_comments_and_strings(content, mask_strings=True)
    code_no_comments = _mask_js_comments_and_strings(content, mask_strings=False)

    for m in re.finditer(r"\bprocess\.env\.([A-Z0-9_]+)\b", code_no_comments_no_strings):
        env_var = m.group(1)
        if _is_secret_env_var_name(env_var):
            counters["env_secret_reads"] += 1
    for m in re.finditer(r"""\bprocess\.env\[\s*['"]([A-Z0-9_]+)['"]\s*\]""", code_no_comments):
        env_var = m.group(1)
        if _is_secret_env_var_name(env_var):
            counters["env_secret_reads"] += 1

    for fb_m in re.finditer(
        r"""\bprocess\.env(?:\.([A-Z0-9_]+)|\[\s*['"]([A-Z0-9_]+)['"]\s*\])[ \t]{0,16}(?:\|\||\?\?)[ \t]{0,16}(?:"((?:[^"\\\n]|\\[^\n])+)"|'((?:[^'\\\n]|\\[^\n])+)')""",
        code_no_comments,
    ):
        env_var = fb_m.group(1) or fb_m.group(2) or ""
        lit_val = fb_m.group(3) if fb_m.group(3) is not None else (fb_m.group(4) or "")
        if env_var and _is_secret_env_var_name(env_var) and not _is_fallback_placeholder(lit_val):
            ln_no = code_no_comments[: fb_m.start()].count("\n") + 1
            key = ("env_fallback", ln_no, env_var)
            if key not in seen_keys:
                seen_keys.add(key)
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="SEC",
                    control_tags=["env_secret_literal_fallback"],
                    summary=f"Secret environment lookup `process.env.{env_var}` includes a non-empty literal fallback.",
                    signal="warning",
                    file_path=rel_path,
                    line_start=ln_no,
                    line_end=ln_no,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"env_var": env_var, "language": "ts_js"},
                    explicit_secrets=[lit_val],
                )

    # 2. Detect commercial LLM SDK imports (A-2 & R4-3: deduplicated per file + top-level package)
    js_comm_llm_imports: dict[str, list[int]] = {}
    for js_imp_m in re.finditer(
        r"""\bimport[ \t]+(?!(?:type\b))([^\n;]{0,180}?)[ \t]+from[ \t]+['"]([^'"]+)['"]""",
        code_no_comments,
    ):
        clause = js_imp_m.group(1).strip()
        pkg = js_imp_m.group(2).strip()
        pkg_base = "/".join(pkg.split("/")[:2]) if pkg.startswith("@") else pkg.split("/")[0]
        if pkg_base in _COMMERCIAL_JS_LLM_PACKAGES:
            azure_only = False
            if pkg_base == "openai":
                brace_m = re.fullmatch(r"\{([^}]+)\}", clause)
                if brace_m:
                    names = {
                        p.strip().split()[0]
                        for p in brace_m.group(1).split(",")
                        if p.strip()
                    }
                    azure_only = bool(names) and names <= {"AzureOpenAI"}
            if not azure_only:
                ln_no = code_no_comments[: js_imp_m.start()].count("\n") + 1
                js_comm_llm_imports.setdefault(pkg_base, []).append(ln_no)
    for js_req_m in re.finditer(r"""\brequire\(\s*['"]([^'"]+)['"]\s*\)""", code_no_comments):
        pkg = js_req_m.group(1).strip()
        pkg_base = "/".join(pkg.split("/")[:2]) if pkg.startswith("@") else pkg.split("/")[0]
        if pkg_base in _COMMERCIAL_JS_LLM_PACKAGES:
            ln_no = code_no_comments[: js_req_m.start()].count("\n") + 1
            js_comm_llm_imports.setdefault(pkg_base, []).append(ln_no)
    for pkg_base, imp_lines in js_comm_llm_imports.items():
        unique_lines = sorted(set(imp_lines))
        first_ln = unique_lines[0]
        line_cnt = len(unique_lines)
        cnt_note = f" ({line_cnt} import lines)" if line_cnt > 1 else ""
        collector.add(
            domain="llm_ai_sdk",
            prefix="LLM",
            control_tags=["llm_sdk_detected", "llm_direct_commercial_client"],
            summary=f"Commercial LLM SDK package `{pkg_base}` imported in TypeScript/JS code{cnt_note}.",
            signal="info",
            file_path=rel_path,
            line_start=first_ln,
            line_end=first_ln,
            file_sha256=file_sha256,
            lines=lines,
            metadata={"provider": pkg_base, "language": "ts_js", "import_based": True, "import_line_count": line_cnt},
        )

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

    code_lines_no_str = code_no_comments_no_strings.splitlines()
    for idx, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("//", "*", "/*")):
            continue
        code_line = code_lines_no_str[idx - 1] if idx - 1 < len(code_lines_no_str) else ""

        for provider, pat, base_tags, summary in sdk_patterns:
            if pat.search(code_line):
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

    # 3. Detect MCP tool registrations, tools: [...] arrays, and structured schema/annotation objects in TS/JS (A-1)
    has_runtime_mcp_import = bool(
        re.search(r"""\b(?:import[ \t]+(?!type\b)[^\n;]*from[ \t]+|require\(\s*)['"]@modelcontextprotocol/""", code_no_comments)
    )
    has_mcp_import = has_runtime_mcp_import

    # 3a. Parse `tools: [ ... ]` arrays (e.g. ListToolsRequestSchema handlers) element by element (A-1)
    tools_array_found = False
    for arr_m in re.finditer(r"\btools[ \t]{0,16}:[ \t]{0,16}\[", code_no_comments):
        # Skip TypeScript interface/type property annotations like `tools: Tool[]` (empty `[]` has no elements)
        arr_start = arr_m.end() - 1
        # Scan balanced `[ ... ]` skipping strings
        depth_sq = 0
        depth_cur = 0
        depth_par = 0
        in_s: str | None = None
        arr_end = -1
        elems: list[tuple[int, int]] = []
        elem_start = arr_start + 1
        k = arr_start
        n_c = len(code_no_comments)
        while k < n_c:
            ch = code_no_comments[k]
            if in_s:
                if ch == "\\" and k + 1 < n_c:
                    k += 2
                    continue
                if ch == in_s:
                    in_s = None
                k += 1
                continue
            if ch in ('"', "'", "`"):
                in_s = ch
            elif ch == "[":
                depth_sq += 1
            elif ch == "]":
                depth_sq -= 1
                if depth_sq == 0:
                    elems.append((elem_start, k))
                    arr_end = k
                    break
            elif ch == "{":
                depth_cur += 1
            elif ch == "}":
                depth_cur = max(0, depth_cur - 1)
            elif ch == "(":
                depth_par += 1
            elif ch == ")":
                depth_par = max(0, depth_par - 1)
            elif ch == "," and depth_sq == 1 and depth_cur == 0 and depth_par == 0:
                elems.append((elem_start, k))
                elem_start = k + 1
            k += 1

        if arr_end == -1:
            continue
        non_empty_elems = [(s, e, code_no_comments[s:e].strip()) for s, e in elems if code_no_comments[s:e].strip()]
        if not non_empty_elems:
            continue
        if not (has_mcp_import or re.search(r"\b(?:ListToolsRequestSchema|inputSchema|readOnlyHint|destructiveHint)\b", code_no_comments)):
            continue
        tools_array_found = True
        for s_off, e_off, el_text in non_empty_elems:
            el_line = code_no_comments[:s_off].count("\n") + 1
            el_end_line = code_no_comments[:e_off].count("\n") + 1
            if not (el_text.startswith("{") and el_text.endswith("}")):
                # Spread (`...otherTools`) or identifier reference: cannot statically count tools (D18)
                key = ("ts_mcp_unresolved", el_line)
                if key not in seen_keys:
                    seen_keys.add(key)
                    collector.add(
                        domain="mcp_agent_tools",
                        prefix="MCP",
                        control_tags=["mcp_tool_count_unresolved"],
                        summary=f"MCP `tools: [...]` array element at line {el_line} is non-literal (spread/variable); tool count unresolved.",
                        signal="warning",
                        file_path=rel_path,
                        line_start=el_line,
                        line_end=el_end_line,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"language": "ts_js", "unresolved": True},
                    )
                continue

            has_schema = _has_non_empty_js_input_schema(el_text)
            ro_m = re.search(r"\breadOnlyHint[ \t]{0,16}:[ \t]{0,16}(true|false)\b", el_text)
            destr_m = re.search(r"\bdestructiveHint[ \t]{0,16}:[ \t]{0,16}(true|false)\b", el_text)
            ro = (ro_m.group(1) == "true") if ro_m else None
            destr = (destr_m.group(1) == "true") if destr_m else None
            nm_m = re.search(r"""\bname[ \t]{0,16}:[ \t]{0,16}['"]([^'"]+)['"]""", el_text)
            tool_name = nm_m.group(1) if nm_m else f"tool_line_{el_line}"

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

            key = ("ts_mcp_arr", el_line, tool_name)
            if key not in seen_keys:
                seen_keys.add(key)
                collector.add(
                    domain="mcp_agent_tools",
                    prefix="MCP",
                    control_tags=tags,
                    summary=(
                        f"TypeScript/JS MCP tool `{tool_name}` in `tools` array "
                        f"(inputSchema={has_schema}, readOnlyHint={ro}, destructiveHint={destr})."
                    ),
                    signal="positive" if destr is not True else "warning",
                    file_path=rel_path,
                    line_start=el_line,
                    line_end=min(el_end_line, el_line + 12),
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

    # 3b. Registration calls: `.registerTool(`, `.tool(`, `.addTool(` on comment/string-stripped code (A-1)
    reg_call_re = re.compile(r"(?:([A-Za-z_$][\w$.]*)\.(registerTool|tool|addTool)|\b(registerTool))[ \t]{0,16}\(")
    reg_lines: list[int] = []
    for idx, cln in enumerate(code_lines_no_str, start=1):
        m_reg = reg_call_re.search(cln)
        if not m_reg:
            continue
        recv = (m_reg.group(1) or "").lower()
        method = m_reg.group(2) or m_reg.group(3) or ""
        if method == "registerTool" or has_mcp_import or any(tok in recv for tok in ("mcp", "server")):
            reg_lines.append(idx)

    # Check whether file is purely TS type/interface declarations (no runtime statements)
    schema_or_ann_lines = [
        idx
        for idx, cln in enumerate(code_lines_no_str, start=1)
        if re.search(r"\b(?:inputSchema|readOnlyHint|destructiveHint)[ \t]{0,16}:", cln)
        and not re.match(r"^\s*(?:export\s+)?(?:interface|type)\b", cln)
    ]

    def _slice_balanced_call(start_line_idx: int) -> tuple[str, int]:
        """Extract the balanced `(...)` call expression starting at 1-indexed `start_line_idx`."""
        first_line = lines[start_line_idx - 1]
        m = reg_call_re.search(first_line)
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
            call_text, call_end_idx = _slice_balanced_call(reg_idx)
            window = (
                "\n".join(lines[max(0, reg_idx - 25) : reg_idx - 1]) + "\n" + call_text
                if len(reg_lines) == 1
                else call_text
            )
            window_no_comments = _mask_js_comments_and_strings(window, mask_strings=False)

            has_schema = _has_non_empty_js_input_schema(window_no_comments)
            ro_m = re.search(r"\breadOnlyHint[ \t]{0,16}:[ \t]{0,16}(true|false)\b", window_no_comments)
            destr_m = re.search(r"\bdestructiveHint[ \t]{0,16}:[ \t]{0,16}(true|false)\b", window_no_comments)
            ro = (ro_m.group(1) == "true") if ro_m else None
            destr = (destr_m.group(1) == "true") if destr_m else None

            name_m = re.search(r"(?:registerTool|\.tool|\.addTool)\s*\(\s*['\"]([^'\"]+)['\"]", call_text)
            if not name_m:
                name_m = re.search(r"\bconst\s+name\s*=\s*['\"]([^'\"]+)['\"]", window)
            tool_name = name_m.group(1) if name_m else Path(rel_path).stem

            if "registerTool.bind(" in lines[reg_idx - 1]:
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
    elif has_mcp_import and not tools_array_found and schema_or_ann_lines:
        # Standalone runtime MCP tool config module (never fires for `import type` / interface-only files)
        first_idx = schema_or_ann_lines[0]
        window = "\n".join(lines[max(0, first_idx - 5) : min(len(lines), first_idx + 20)])
        window_nc = _mask_js_comments_and_strings(window, mask_strings=False)
        has_schema = _has_non_empty_js_input_schema(window_nc)
        ro_m = re.search(r"\breadOnlyHint[ \t]{0,16}:[ \t]{0,16}(true|false)\b", window_nc)
        destr_m = re.search(r"\bdestructiveHint[ \t]{0,16}:[ \t]{0,16}(true|false)\b", window_nc)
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


_DOCKER_SHA256_RE = re.compile(r"@sha256:[0-9a-fA-F]{64}$")
_DOCKER_ARG_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:-|-)([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)")
_DOCKER_HEREDOC_TOKEN_RE = re.compile(r"<<(-)?['\"]?([A-Za-z_][A-Za-z0-9_-]*)['\"]?")


def _expand_dockerfile_args(text: str, arg_map: dict[str, str]) -> str:
    """Resolve $VAR / ${VAR} / ${VAR:-default} in a Dockerfile image string using known ARG defaults."""
    def _rep(m: re.Match[str]) -> str:
        name = m.group(1) or m.group(4) or ""
        op = m.group(2)
        default_val = m.group(3)
        if name in arg_map:
            val = arg_map[name]
            if op == ":-" and not val and default_val is not None:
                return default_val
            return val
        if op in (":-", "-") and default_val is not None:
            return default_val
        return m.group(0)

    return _DOCKER_ARG_VAR_RE.sub(_rep, text)


def _iter_dockerfile_instructions(lines: list[str]) -> list[tuple[int, str, str]]:
    """Linear-time Dockerfile logical instruction parser handling tabs, backslash continuations, and heredocs (A-4 / A-8)."""
    instructions: list[tuple[int, str, str]] = []
    n = len(lines)
    i = 0
    while i < n:
        raw = lines[i]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        start_line = i + 1
        parts = [stripped]
        # Join backslash line continuations
        while parts[-1].endswith("\\") and i + 1 < n:
            parts[-1] = parts[-1][:-1].rstrip()
            i += 1
            nxt = lines[i].strip()
            if nxt.startswith("#"):
                continue
            parts.append(nxt)
        combined = " ".join(p for p in parts if p)
        i += 1

        # Skip heredoc bodies declared on this instruction (e.g. COPY <<EOF ..., RUN <<EOF ...)
        heredoc_delims = [hm.group(2) for hm in _DOCKER_HEREDOC_TOKEN_RE.finditer(combined)]
        for delim in heredoc_delims:
            while i < n:
                if lines[i].strip() == delim:
                    i += 1
                    break
                i += 1

        dm = re.match(r"^([A-Za-z]+)[ \t]+(.*)$", combined)
        if dm:
            instructions.append((start_line, dm.group(1).upper(), dm.group(2).strip()))
    return instructions


def _analyze_dockerfile(
    rel_path: str,
    lines: list[str],
    file_sha256: str,
    collector: _FactCollector | _RiskOnlyCollector,
) -> None:
    """Analyze Dockerfile / Containerfile for image pinning (FROM & external --from=), ARG resolution, and final-stage USER (A-4)."""
    image_refs: list[tuple[int, str, bool]] = []  # (line_no, resolved_image, is_internal_stage_ref)
    defined_stages: set[str] = set()
    stage_count = 0
    final_stage_users: list[tuple[int, str]] = []
    global_args: dict[str, str] = {}
    stage_args: dict[str, str] = {}
    seen_from = False

    for idx, directive, rest in _iter_dockerfile_instructions(lines):
        if directive == "ARG":
            for arg_tok in rest.split():
                if "=" in arg_tok:
                    ak, av = arg_tok.split("=", 1)
                    av_clean = av.strip().strip("\"'")
                    if seen_from:
                        stage_args[ak.strip()] = av_clean
                    else:
                        global_args[ak.strip()] = av_clean
        elif directive == "FROM":
            seen_from = True
            stage_args = dict(global_args)
            final_stage_users = []
            tokens = rest.split()
            while tokens and tokens[0].startswith("--"):
                tokens.pop(0)
            if not tokens:
                continue
            raw_image = tokens[0]
            resolved_image = _expand_dockerfile_args(raw_image, global_args)
            is_stage_ref = resolved_image.lower() in defined_stages or (
                re.fullmatch(r"\d+", resolved_image) is not None and int(resolved_image) < stage_count
            )
            image_refs.append((idx, resolved_image, is_stage_ref))
            for t_idx in range(1, len(tokens) - 1):
                if tokens[t_idx].upper() == "AS":
                    defined_stages.add(tokens[t_idx + 1].lower())
                    break
            stage_count += 1
        elif directive == "COPY":
            for m_from in re.finditer(r"(?:^|[ \t])--from=([^\s]+)", rest):
                raw_ref = m_from.group(1).strip("\"'")
                res_ref = _expand_dockerfile_args(raw_ref, stage_args)
                is_stage_ref = res_ref.lower() in defined_stages or (
                    re.fullmatch(r"\d+", res_ref) is not None and int(res_ref) < stage_count
                )
                if not is_stage_ref:
                    image_refs.append((idx, res_ref, False))
        elif directive == "RUN":
            for m_mount in re.finditer(r"(?:^|[ \t])--mount=([^\s]+)", rest):
                for part in m_mount.group(1).split(","):
                    if part.startswith("from="):
                        raw_ref = part[5:].strip("\"'")
                        res_ref = _expand_dockerfile_args(raw_ref, stage_args)
                        is_stage_ref = res_ref.lower() in defined_stages or (
                            re.fullmatch(r"\d+", res_ref) is not None and int(res_ref) < stage_count
                        )
                        if not is_stage_ref:
                            image_refs.append((idx, res_ref, False))
        elif directive == "USER":
            parts = rest.split()
            if parts:
                final_stage_users.append((idx, parts[0]))
        elif directive == "HEALTHCHECK":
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

    for idx, image, is_stage_ref in image_refs:
        if is_stage_ref:
            continue
        if "$" in image:
            collector.add(
                domain="iac_encryption_infra",
                prefix="INF",
                control_tags=["container_image_unresolved"],
                summary=f"Container image reference `{image}` contains an unresolved build argument variable.",
                signal="warning",
                file_path=rel_path,
                line_start=idx,
                line_end=idx,
                file_sha256=file_sha256,
                lines=lines,
                metadata={"image": image, "unresolved": True},
            )
            continue

        is_scratch = image.lower() == "scratch"
        has_valid_digest = bool(_DOCKER_SHA256_RE.search(image))
        if "@sha256:" in image and not has_valid_digest:
            collector.add(
                domain="iac_encryption_infra",
                prefix="INF",
                control_tags=["container_image_unpinned"],
                summary=f"Container base image `{image}` has a malformed `@sha256:` digest (expected 64 hex chars).",
                signal="warning",
                file_path=rel_path,
                line_start=idx,
                line_end=idx,
                file_sha256=file_sha256,
                lines=lines,
                metadata={"image": image},
            )
            continue

        image_no_digest = image.split("@", 1)[0]
        last_segment = image_no_digest.rsplit("/", 1)[-1]
        tag_part = last_segment.split(":", 1)[1] if ":" in last_segment else ""
        tag_low = tag_part.lower()
        has_explicit_version_tag = (
            bool(tag_part)
            and tag_low != "latest"
            and not tag_low.startswith("latest-")
            and any(ch.isdigit() for ch in tag_part)
        )
        if is_scratch or has_valid_digest:
            collector.add(
                domain="iac_encryption_infra",
                prefix="INF",
                control_tags=["container_image_pinned", "container_image_digest_pinned"],
                summary=(
                    f"Container base image `{image}` is pinned by SHA-256 digest."
                    if has_valid_digest
                    else "Container base image uses minimal `scratch`."
                ),
                signal="positive",
                file_path=rel_path,
                line_start=idx,
                line_end=idx,
                file_sha256=file_sha256,
                lines=lines,
                metadata={"image": image, "pinned_digest": has_valid_digest, "pin_kind": "digest" if has_valid_digest else "scratch"},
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
            is_uid_zero = bool(re.fullmatch(r"[+-]?\d+", user_name_part)) and int(user_name_part) == 0
            if user_name_part == "root" or is_uid_zero:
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
    elif seen_from:
        last_from_line = next((ln for ln, _, _ in reversed(image_refs)), 1)
        collector.add(
            domain="iac_encryption_infra",
            prefix="INF",
            control_tags=["container_runs_as_root"],
            summary="Dockerfile final stage does not specify a non-root `USER` directive (defaults to root).",
            signal="risk",
            file_path=rel_path,
            line_start=last_from_line,
            line_end=len(lines),
            file_sha256=file_sha256,
            lines=lines,
            metadata={"user": "root (implicit)"},
        )


_HCL_HEREDOC_RE = re.compile(r"<<(-)?([A-Za-z_][A-Za-z0-9_-]*)[ \t]*\r?\n")


def _strip_hcl_comments(text: str) -> tuple[str, bool]:
    """Strip HCL #, //, and /* ... */ comments outside quoted strings, ${...} interpolations, and heredocs.

    Returns (clean_text, had_unclosed_block_comment). Preserves line numbers.
    """
    out: list[str] = []
    i = 0
    n = len(text)
    unclosed_comment = False

    while i < n:
        ch = text[i]

        # Heredoc <<EOF or <<-EOF: copy verbatim until closing delimiter line
        if ch == "<" and i + 1 < n and text[i + 1] == "<":
            hm = _HCL_HEREDOC_RE.match(text, i)
            if hm:
                indented = bool(hm.group(1))
                delim = hm.group(2)
                out.append(hm.group(0))
                i = hm.end()
                while i < n:
                    nl = text.find("\n", i)
                    if nl == -1:
                        line = text[i:]
                        i = n
                    else:
                        line = text[i : nl + 1]
                        i = nl + 1
                    out.append(line)
                    check = line.strip() if indented else line.rstrip("\r\n")
                    if check == delim:
                        break
                continue

        # Double-quoted HCL string (single-line, with ${...} interpolation support)
        if ch == '"':
            out.append(ch)
            i += 1
            interp_depth = 0
            nested_str = False
            while i < n:
                c = text[i]
                if c == "\n":
                    out.append(c)
                    i += 1
                    break
                if nested_str:
                    out.append(c)
                    if c == "\\" and i + 1 < n and text[i + 1] != "\n":
                        out.append(text[i + 1])
                        i += 2
                        continue
                    if c == '"':
                        nested_str = False
                    i += 1
                    continue
                if interp_depth > 0:
                    out.append(c)
                    if c == '"':
                        nested_str = True
                    elif c == "{":
                        interp_depth += 1
                    elif c == "}":
                        interp_depth -= 1
                    i += 1
                    continue
                if c == "\\" and i + 1 < n and text[i + 1] != "\n":
                    out.append(c)
                    out.append(text[i + 1])
                    i += 2
                    continue
                if c == "$" and i + 1 < n and text[i + 1] == "{":
                    out.append("${")
                    interp_depth = 1
                    i += 2
                    continue
                out.append(c)
                i += 1
                if c == '"':
                    break
            continue

        # Line comment #
        if ch == "#":
            nl = text.find("\n", i)
            i = n if nl == -1 else nl
            continue

        # Line comment //
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i)
            i = n if nl == -1 else nl
            continue

        # Block comment /* ... */
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            closed = False
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    i += 2
                    closed = True
                    break
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            if not closed:
                unclosed_comment = True
            continue

        out.append(ch)
        i += 1

    return "".join(out), unclosed_comment


def _scan_hcl_block_end(text: str, open_brace_idx: int) -> int:
    """Return index right after the matching `}` for `{` at open_brace_idx, ignoring strings and heredocs."""
    n = len(text)
    i = open_brace_idx + 1
    depth = 1
    while i < n and depth > 0:
        ch = text[i]
        if ch == "<" and i + 1 < n and text[i + 1] == "<":
            hm = _HCL_HEREDOC_RE.match(text, i)
            if hm:
                indented = bool(hm.group(1))
                delim = hm.group(2)
                i = hm.end()
                while i < n:
                    nl = text.find("\n", i)
                    if nl == -1:
                        line = text[i:]
                        i = n
                    else:
                        line = text[i : nl + 1]
                        i = nl + 1
                    if (line.strip() if indented else line.rstrip("\r\n")) == delim:
                        break
                continue
        if ch == '"':
            i += 1
            interp_depth = 0
            nested_str = False
            while i < n:
                c = text[i]
                if c == "\n":
                    i += 1
                    break
                if nested_str:
                    if c == "\\" and i + 1 < n and text[i + 1] != "\n":
                        i += 2
                        continue
                    if c == '"':
                        nested_str = False
                    i += 1
                    continue
                if interp_depth > 0:
                    if c == '"':
                        nested_str = True
                    elif c == "{":
                        interp_depth += 1
                    elif c == "}":
                        interp_depth -= 1
                    i += 1
                    continue
                if c == "\\" and i + 1 < n and text[i + 1] != "\n":
                    i += 2
                    continue
                if c == "$" and i + 1 < n and text[i + 1] == "{":
                    interp_depth = 1
                    i += 2
                    continue
                i += 1
                if c == '"':
                    break
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        i += 1
    return i


def _extract_nested_hcl_blocks(body: str, block_keyword: str) -> list[str]:
    """Extract nested HCL sub-blocks such as `ingress { ... }` from a comment-stripped body (string/heredoc-aware)."""
    results: list[str] = []
    pat = re.compile(rf"\b{re.escape(block_keyword)}[ \t]{{0,32}}\{{")
    pos = 0
    while True:
        m = pat.search(body, pos)
        if not m:
            break
        brace_idx = m.end() - 1
        end_idx = _scan_hcl_block_end(body, brace_idx)
        results.append(body[brace_idx + 1 : max(brace_idx + 1, end_idx - 1)])
        pos = end_idx
    return results


def _extract_top_level_hcl_attrs(block_body: str) -> dict[str, str]:
    """Extract depth-0 attribute assignments (`key = value`) inside an HCL block body (ignoring nested blocks/tags/heredocs)."""
    open_idx = block_body.find("{")
    if open_idx == -1:
        return {}
    close_idx = block_body.rfind("}")
    inner = block_body[open_idx + 1 : close_idx if close_idx > open_idx else len(block_body)]

    attrs: dict[str, str] = {}
    i = 0
    n = len(inner)
    depth = 0
    bracket_depth = 0
    in_heredoc = False
    heredoc_delim = ""
    heredoc_indented = False

    while i < n:
        nl = inner.find("\n", i)
        if nl == -1:
            raw_line = inner[i:]
            i = n
        else:
            raw_line = inner[i:nl]
            i = nl + 1

        if in_heredoc:
            check = raw_line.strip() if heredoc_indented else raw_line.rstrip("\r")
            if check == heredoc_delim:
                in_heredoc = False
            continue

        stripped = raw_line.strip()
        if depth == 0 and bracket_depth == 0 and stripped:
            am = re.match(r"^([A-Za-z_][A-Za-z0-9_-]*)[ \t]{0,32}=(?!=)[ \t]{0,32}(.+)$", stripped)
            if am:
                attrs[am.group(1)] = am.group(2).strip()

        # Advance brace/bracket/heredoc depth across this line (ignoring strings)
        j = 0
        ln_len = len(raw_line)
        while j < ln_len:
            ch = raw_line[j]
            if ch == "<" and j + 1 < ln_len and raw_line[j + 1] == "<":
                hm = re.match(r"<<(-)?([A-Za-z_][A-Za-z0-9_-]*)[ \t]*\r?$", raw_line[j:])
                if hm:
                    in_heredoc = True
                    heredoc_indented = bool(hm.group(1))
                    heredoc_delim = hm.group(2)
                    break
            if ch == '"':
                j += 1
                while j < ln_len:
                    if raw_line[j] == "\\" and j + 1 < ln_len:
                        j += 2
                        continue
                    if raw_line[j] == '"':
                        j += 1
                        break
                    j += 1
                continue
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth = max(0, depth - 1)
            elif ch == "[":
                bracket_depth += 1
            elif ch == "]":
                bracket_depth = max(0, bracket_depth - 1)
            j += 1
    return attrs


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

_ALLOWED_ELB_TLS_POLICIES_RE = re.compile(
    r"^ELBSecurityPolicy-(?:TLS13-1-[23]-|TLS-1-2-|FS-1-2-)[A-Za-z0-9-]+$"
)
_ALLOWED_MIN_PROTOCOL_RE = re.compile(r"^TLSv1\.[23](?:_[A-Za-z0-9._-]+)?$")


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


def _parse_cidrs_and_check_open(rule_body: str) -> tuple[str, list[str]]:
    """Parse literal CIDR attributes (`cidr_blocks`, `ipv6_cidr_blocks`, `cidr_ipv4`, `cidr_ipv6`).

    Returns (status, open_cidrs) where status is 'ok', 'open', or 'unresolved'.
    Uses stdlib `ipaddress`: any prefixlen < 8 (e.g. 0.0.0.0/0, 0.0.0.0/1, 128.0.0.0/1, ::/0, 0::/0) is treated as open.
    """
    cidr_strings: list[str] = []
    for attr in ("cidr_blocks", "ipv6_cidr_blocks"):
        for m in re.finditer(rf"\b{attr}[ \t]{{0,32}}=[ \t]{{0,32}}", rule_body):
            rest_idx = m.end()
            if rest_idx >= len(rule_body) or rule_body[rest_idx] != "[":
                return "unresolved", []
            raw_list, closed = _extract_hcl_list_value(rule_body, rest_idx)
            if not closed or not re.fullmatch(
                r'\[\s*(?:"[^"$]*"\s*(?:,\s*"[^"$]*"\s*)*,?\s*)?\]',
                raw_list,
                re.DOTALL,
            ):
                return "unresolved", []
            cidr_strings.extend(re.findall(r'"([^"]+)"', raw_list))

    for attr in ("cidr_ipv4", "cidr_ipv6"):
        for m in re.finditer(rf"\b{attr}[ \t]{{0,32}}=[ \t]{{0,32}}([^\n]+)", rule_body):
            val = m.group(1).strip()
            sm = re.fullmatch(r'"([^"$]+)"', val)
            if not sm:
                return "unresolved", []
            cidr_strings.append(sm.group(1))

    open_cidrs: list[str] = []
    for raw_c in cidr_strings:
        try:
            net = ipaddress.ip_network(raw_c.strip(), strict=False)
        except ValueError:
            return "unresolved", []
        if net.prefixlen < 8:
            open_cidrs.append(str(net))

    return ("open", open_cidrs) if open_cidrs else ("ok", [])


def _inspect_ingress_rule(rule_body: str) -> tuple[str, str]:
    """Classify a comment-stripped ingress block as 'risk', 'unresolved', 'non_web_open', or 'ok'."""
    cidr_status, open_cidrs = _parse_cidrs_and_check_open(rule_body)
    if cidr_status == "unresolved":
        return "unresolved", "non-literal or invalid CIDR"

    for attr in ("from_port", "to_port"):
        for m in re.finditer(rf"\b{attr}[ \t]{{0,32}}=[ \t]{{0,32}}([^\n]+)", rule_body):
            val = m.group(1).strip()
            if not re.fullmatch(r'"?-?\d+"?', val):
                return "unresolved", f"non-literal {attr}"

    for attr in ("protocol", "ip_protocol"):
        for m in re.finditer(rf"\b{attr}[ \t]{{0,32}}=[ \t]{{0,32}}([^\n]+)", rule_body):
            val = m.group(1).strip()
            if not re.fullmatch(r'(?:"[^"$]*"|-?\d+)', val):
                return "unresolved", f"non-literal {attr}"

    if cidr_status != "open":
        return "ok", ""

    is_admin_open, admin_detail = _is_ingress_rule_open_to_admin(rule_body, assume_open_cidr=True)
    if is_admin_open:
        return "risk", f"{admin_detail} ({', '.join(open_cidrs[:2])})"

    from_m = re.search(r'\bfrom_port[ \t]{0,32}=[ \t]{0,32}"?(-?\d+)"?', rule_body)
    to_m = re.search(r'\bto_port[ \t]{0,32}=[ \t]{0,32}"?(-?\d+)"?', rule_body)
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


def _is_ingress_rule_open_to_admin(rule_body: str, *, assume_open_cidr: bool = False) -> tuple[bool, str]:
    """Check whether a comment-stripped ingress rule exposes admin/DB ports or all traffic to an open CIDR."""
    if not assume_open_cidr:
        cidr_status, _ = _parse_cidrs_and_check_open(rule_body)
        if cidr_status != "open":
            return False, ""
    proto_m = re.search(r'\b(?:protocol|ip_protocol)[ \t]{0,32}=[ \t]{0,32}"?(-1|all|[A-Za-z0-9_-]+)"?', rule_body, re.IGNORECASE)
    proto = proto_m.group(1).strip().lower() if proto_m else ""
    if proto in ("-1", "all"):
        return True, "all protocols/ports (-1)"
    from_m = re.search(r'\bfrom_port[ \t]{0,32}=[ \t]{0,32}"?(-?\d+)"?', rule_body)
    to_m = re.search(r'\bto_port[ \t]{0,32}=[ \t]{0,32}"?(-?\d+)"?', rule_body)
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


def _find_tf_blocks(clean_text: str) -> list[tuple[str, str, str, int, int, str]]:
    """Linear-time, string/heredoc-aware Terraform HCL block splitter returning (kind, type, name, start, end, body)."""
    blocks: list[tuple[str, str, str, int, int, str]] = []
    res_header_re = re.compile(
        r'^[ \t]{0,64}resource[ \t]{1,32}(?:"([^"]+)"|([A-Za-z_][A-Za-z0-9_-]*))[ \t]{1,32}(?:"([^"]+)"|([A-Za-z_][A-Za-z0-9_-]*))[ \t]{0,32}\{'
    )
    mod_header_re = re.compile(r'^[ \t]{0,64}module[ \t]{1,32}(?:"([^"]+)"|([A-Za-z_][A-Za-z0-9_-]*))[ \t]{0,32}\{')

    pos = 0
    n = len(clean_text)
    line_no = 1
    while pos < n:
        nl = clean_text.find("\n", pos)
        line_end = n if nl == -1 else nl
        line_slice = clean_text[pos:line_end]

        rm = res_header_re.match(line_slice)
        mm = None if rm else mod_header_re.match(line_slice)
        if rm or mm:
            brace_idx = pos + (rm.end() if rm else mm.end()) - 1  # type: ignore[union-attr]
            end_idx = _scan_hcl_block_end(clean_text, brace_idx)
            body = clean_text[pos:end_idx]
            start_line = line_no
            end_line = start_line + body.count("\n")
            if rm:
                res_type = rm.group(1) or rm.group(2) or ""
                res_name = rm.group(3) or rm.group(4) or ""
                blocks.append(("resource", res_type, res_name, start_line, end_line, body))
            else:
                mod_name = mm.group(1) or mm.group(2) or ""  # type: ignore[union-attr]
                blocks.append(("module", "module", mod_name, start_line, end_line, body))
            line_no = end_line
            if end_idx < n and clean_text[end_idx] == "\n":
                line_no += 1
                pos = end_idx + 1
            else:
                pos = end_idx
        else:
            pos = line_end + 1 if nl != -1 else n
            line_no += 1
    return blocks


def _has_secure_transport_deny_statement(body: str) -> bool:
    """A-3: Require Effect=Deny AND aws:SecureTransport=false within the SAME IAM statement."""
    # 1. Check HCL `statement { ... }` blocks (aws_iam_policy_document)
    for stmt in _extract_nested_hcl_blocks(body, "statement"):
        if (
            re.search(r'\beffect[ \t]{0,16}=[ \t]{0,16}"Deny"', stmt, re.IGNORECASE)
            and "aws:SecureTransport" in stmt
            and re.search(r'"?false"?', stmt, re.IGNORECASE)
        ):
            return True
    # 2. Check JSON `"Statement": [ { ... } ]` or inline JSON statements in policy strings/heredocs
    for sm in re.finditer(r"\{", body):
        end_i = _scan_hcl_block_end(body, sm.start())
        chunk = body[sm.start() : end_i]
        # Only consider leaf-ish statement objects (containing "Effect" and "Condition")
        if '"Effect"' in chunk and '"Condition"' in chunk and '"Statement"' not in chunk:
            if (
                re.search(r'"Effect"\s*:\s*"Deny"', chunk, re.IGNORECASE)
                and "aws:SecureTransport" in chunk
                and re.search(r'"aws:SecureTransport"\s*:\s*(?:"false"|false)\b', chunk, re.IGNORECASE)
            ):
                return True
    return False


def _is_non_empty_kms_ref(val: str | None) -> bool:
    if val is None:
        return False
    s = val.strip()
    if not s or s.lower() == "null" or s in ('""', "''"):
        return False
    return True


def _analyze_terraform_file(
    rel_path: str,
    lines: list[str],
    file_sha256: str,
    collector: _FactCollector | _RiskOnlyCollector,
    *,
    tf_repo_state: dict[str, Any] | None = None,
) -> None:
    """Analyze Terraform HCL files (after comment stripping) for KMS, encryption, TLS, logs, backups, SGs."""
    clean_text, had_unclosed_comment = _strip_hcl_comments("\n".join(lines))
    if had_unclosed_comment:
        collector.add(
            domain="iac_encryption_infra",
            prefix="IAC",
            control_tags=["terraform_parse_incomplete"],
            summary=f"Unclosed `/*` block comment in `{rel_path}`; Terraform IaC analysis is incomplete.",
            signal="warning",
            file_path=rel_path,
            line_start=1,
            line_end=len(lines),
            file_sha256=file_sha256,
            lines=lines,
            metadata={"reason": "unclosed_block_comment"},
            context=0,
        )

    blocks = _find_tf_blocks(clean_text)

    has_external_sg_rules = any(
        kind == "module" or res_type in ("aws_security_group_rule", "aws_vpc_security_group_ingress_rule")
        for kind, res_type, _, _, _, _ in blocks
    )
    if tf_repo_state is not None and has_external_sg_rules:
        tf_repo_state["has_external_sg_rules"] = True

    for kind, res_type, res_name, start, end, body in blocks:
        top_attrs = _extract_top_level_hcl_attrs(body)

        # S-5: Ignore positive controls on resources with literal `count = 0`
        is_count_zero = top_attrs.get("count") == "0"

        # Module blocks: detect explicit encrypted = false / storage_encrypted = false (S-5)
        if kind == "module":
            for enc_key in ("encrypted", "storage_encrypted"):
                ev = top_attrs.get(enc_key)
                if ev is not None and ev.lower() == "false":
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="IAC",
                        control_tags=["storage_unencrypted_at_rest"],
                        summary=f"Terraform module `{res_name}` sets `{enc_key} = false`.",
                        signal="risk",
                        file_path=rel_path,
                        line_start=start,
                        line_end=end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"resource": f"module.{res_name}", "attribute": enc_key},
                        context=0,
                    )
            continue

        # Track S3 buckets and public access blocks repo-wide for S-5 (AP-14)
        if res_type == "aws_s3_bucket" and not is_count_zero:
            if tf_repo_state is not None:
                lit_bname = top_attrs.get("bucket", "").strip('"')
                tf_repo_state["s3_buckets"].append((res_name, lit_bname, rel_path, start, end, file_sha256, lines))
            acl_val = top_attrs.get("acl", "").strip('"').lower()
            if acl_val in ("public-read", "public-read-write"):
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="IAC",
                    control_tags=["s3_public_acl"],
                    summary=f"S3 bucket `{res_name}` configures public ACL (`acl = \"{acl_val}\"`).",
                    signal="risk",
                    file_path=rel_path,
                    line_start=start,
                    line_end=end,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"resource": f"{res_type}.{res_name}", "acl": acl_val},
                    context=0,
                )
            continue

        if res_type == "aws_s3_bucket_acl" and not is_count_zero:
            acl_val = top_attrs.get("acl", "").strip('"').lower()
            if acl_val in ("public-read", "public-read-write"):
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="IAC",
                    control_tags=["s3_public_acl"],
                    summary=f"S3 bucket ACL `{res_name}` grants public access (`acl = \"{acl_val}\"`).",
                    signal="risk",
                    file_path=rel_path,
                    line_start=start,
                    line_end=end,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"resource": f"{res_type}.{res_name}", "acl": acl_val},
                    context=0,
                )
            continue

        # KMS External Key (cannot rotate automatically -> halts AP-12) (A-3)
        if res_type == "aws_kms_external_key" and not is_count_zero:
            collector.add(
                domain="iac_encryption_infra",
                prefix="IAC",
                control_tags=["kms_managed_key", "kms_key_rotation_disabled"],
                summary=f"External KMS key `{res_name}` does not support automatic AWS KMS key rotation.",
                signal="warning",
                file_path=rel_path,
                line_start=start,
                line_end=end,
                file_sha256=file_sha256,
                lines=lines,
                metadata={"resource": f"{res_type}.{res_name}", "key_rotation": False},
                context=0,
            )

        # KMS Key & Rotation (A-3: top-level attributes only; literal true; GCP rotation_period <= 366d)
        elif res_type in ("aws_kms_key", "google_kms_crypto_key", "azurerm_key_vault_key"):
            if is_count_zero:
                continue
            tags = ["kms_managed_key"]
            rot_enabled = False
            rot_detail = "Automatic key rotation is not enabled (`enable_key_rotation = true` missing)."

            if res_type == "google_kms_crypto_key":
                rp_raw = top_attrs.get("rotation_period", "")
                rp_m = re.fullmatch(r'"(\d+)s"', rp_raw)
                if rp_m:
                    secs = int(rp_m.group(1))
                    if 0 < secs <= 366 * 86400:
                        rot_enabled = True
                        rot_detail = f"`rotation_period = \"{secs}s\"` (<= 366 days) detected."
                    else:
                        rot_detail = f"`rotation_period = \"{secs}s\"` exceeds annual rotation threshold (366 days)."
                elif rp_raw:
                    rot_detail = f"Non-literal or unrecognized `rotation_period = {rp_raw}`."
            else:
                ekr = top_attrs.get("enable_key_rotation", "")
                if ekr == "true":
                    rot_enabled = True
                    rot_detail = "`enable_key_rotation = true` detected."
                elif ekr:
                    rot_detail = f"`enable_key_rotation = {ekr}` is not literal `true`."

            if rot_enabled:
                tags.append("kms_key_rotation")
            else:
                tags.append("kms_key_rotation_disabled")
            collector.add(
                domain="iac_encryption_infra",
                prefix="IAC",
                control_tags=tags,
                summary=f"Cloud KMS key resource `{res_type}.{res_name}` defined. {rot_detail}",
                signal="positive" if rot_enabled else "warning",
                file_path=rel_path,
                line_start=start,
                line_end=end,
                file_sha256=file_sha256,
                lines=lines,
                metadata={"resource": f"{res_type}.{res_name}", "key_rotation": rot_enabled},
                context=0,
            )

        # S3 Encryption at Rest (S-5: require aws:kms / aws:kms:dsse or non-null/non-empty kms_master_key_id; AES256/var blocks)
        elif res_type == "aws_s3_bucket_server_side_encryption_configuration":
            if is_count_zero:
                continue
            default_blocks = _extract_nested_hcl_blocks(body, "apply_server_side_encryption_by_default")
            target_blocks = default_blocks or [body]
            for db_block in target_blocks:
                b_attrs = _extract_top_level_hcl_attrs("{" + db_block + "}")
                raw_algo = b_attrs.get("sse_algorithm", "")
                algo_m = re.fullmatch(r'"([^"$]+)"', raw_algo)
                algo = algo_m.group(1) if algo_m else ""
                kms_ref = b_attrs.get("kms_master_key_id")
                has_kms_ref = _is_non_empty_kms_ref(kms_ref)

                if raw_algo and not algo_m:
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="IAC",
                        control_tags=["encryption_at_rest_unresolved"],
                        summary=f"S3 encryption `{res_name}` uses non-literal `sse_algorithm = {raw_algo}`.",
                        signal="warning",
                        file_path=rel_path,
                        line_start=start,
                        line_end=end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"resource": f"{res_type}.{res_name}", "unresolved": True},
                        context=0,
                    )
                elif algo.lower() in ("aws:kms", "aws:kms:dsse") or (has_kms_ref and algo.lower() != "aes256"):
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

        # Other AWS Storage resources (S-5: aws_ebs_volume, aws_efs_file_system, aws_redshift_cluster)
        elif res_type in ("aws_ebs_volume", "aws_efs_file_system", "aws_redshift_cluster"):
            if is_count_zero:
                continue
            enc_val = top_attrs.get("encrypted")
            if enc_val == "false":
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="IAC",
                    control_tags=["storage_unencrypted_at_rest"],
                    summary=f"Storage resource `{res_type}.{res_name}` explicitly sets `encrypted = false`.",
                    signal="risk",
                    file_path=rel_path,
                    line_start=start,
                    line_end=end,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"resource": f"{res_type}.{res_name}"},
                    context=0,
                )
            elif enc_val is not None and enc_val != "true":
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="IAC",
                    control_tags=["encryption_at_rest_unresolved"],
                    summary=f"Storage resource `{res_type}.{res_name}` sets non-literal `encrypted = {enc_val}`.",
                    signal="warning",
                    file_path=rel_path,
                    line_start=start,
                    line_end=end,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"resource": f"{res_type}.{res_name}", "unresolved": True},
                    context=0,
                )

        # AWS Managed DB Encryption & Backups (S-5: top-level attributes only; ignore nested tags; non-literal blocks)
        elif res_type in ("aws_db_instance", "aws_rds_cluster", "aws_docdb_cluster", "aws_neptune_cluster"):
            if is_count_zero:
                continue
            se_val = top_attrs.get("storage_encrypted")
            if se_val == "true":
                kms_val = (
                    top_attrs.get("kms_key_id")
                    or top_attrs.get("kms_key_name")
                    or top_attrs.get("encryption_key")
                )
                has_kms_key = _is_non_empty_kms_ref(kms_val)
                if has_kms_key:
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="IAC",
                        control_tags=["encryption_at_rest", "db_encryption", "db_encryption_kms"],
                        summary=f"Managed database `{res_type}.{res_name}` sets `storage_encrypted = true` with KMS key reference.",
                        signal="positive",
                        file_path=rel_path,
                        line_start=start,
                        line_end=end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"resource": f"{res_type}.{res_name}", "kms": True},
                        context=0,
                    )
                else:
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="IAC",
                        control_tags=["encryption_at_rest", "db_encryption", "db_encryption_no_kms"],
                        summary=(
                            f"Managed database `{res_type}.{res_name}` sets `storage_encrypted = true` "
                            "without a non-empty KMS key reference."
                        ),
                        signal="warning",
                        file_path=rel_path,
                        line_start=start,
                        line_end=end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"resource": f"{res_type}.{res_name}", "kms": False},
                        context=0,
                    )
            elif se_val is None or se_val == "false":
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
            else:
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="IAC",
                    control_tags=["encryption_at_rest_unresolved"],
                    summary=f"Managed database `{res_type}.{res_name}` sets non-literal `storage_encrypted = {se_val}`.",
                    signal="warning",
                    file_path=rel_path,
                    line_start=start,
                    line_end=end,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"resource": f"{res_type}.{res_name}", "unresolved": True},
                    context=0,
                )

            bak_raw = top_attrs.get("backup_retention_period")
            if bak_raw is not None:
                bak_m = re.fullmatch(r'"?(\d+)"?', bak_raw)
                if bak_m:
                    days = int(bak_m.group(1))
                    if days > 0:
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
                    else:
                        collector.add(
                            domain="logging_monitoring",
                            prefix="BKP",
                            control_tags=["backup_disabled"],
                            summary=f"Managed database `{res_type}.{res_name}` disables automated backups (`backup_retention_period = 0`).",
                            signal="warning",
                            file_path=rel_path,
                            line_start=start,
                            line_end=end,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"resource": f"{res_type}.{res_name}", "backup_retention_days": 0},
                            context=0,
                        )
                else:
                    collector.add(
                        domain="logging_monitoring",
                        prefix="BKP",
                        control_tags=["backup_unresolved"],
                        summary=f"Managed database `{res_type}.{res_name}` sets non-literal `backup_retention_period = {bak_raw}`.",
                        signal="warning",
                        file_path=rel_path,
                        line_start=start,
                        line_end=end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"resource": f"{res_type}.{res_name}", "unresolved": True},
                        context=0,
                    )

        # S3 Public Access Block (bucket-level & account-level) (S-5)
        elif res_type in ("aws_s3_bucket_public_access_block", "aws_s3_account_public_access_block"):
            if is_count_zero:
                continue
            blocks_all = all(
                top_attrs.get(flag) == "true"
                for flag in (
                    "block_public_acls",
                    "block_public_policy",
                    "ignore_public_acls",
                    "restrict_public_buckets",
                )
            )
            if tf_repo_state is not None and blocks_all:
                if res_type == "aws_s3_account_public_access_block":
                    tf_repo_state["account_public_access_block"] = True
                else:
                    tf_repo_state["covered_s3_refs"].add(top_attrs.get("bucket", "").strip())
            collector.add(
                domain="iac_encryption_infra",
                prefix="IAC",
                control_tags=["public_access_blocked"] if blocks_all else ["public_access_partial"],
                summary=(
                    f"S3 Public Access Block `{res_name}` sets all 4 public-access restriction flags to `true`."
                    if blocks_all
                    else f"S3 Public Access Block `{res_name}` is partially configured or uses non-literal flag values."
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

        # S3 Versioning (S-5: Enabled positive, Suspended/Disabled warning, non-literal unresolved)
        elif res_type == "aws_s3_bucket_versioning":
            if is_count_zero:
                continue
            vc_blocks = _extract_nested_hcl_blocks(body, "versioning_configuration")
            vc_attrs = _extract_top_level_hcl_attrs("{" + vc_blocks[0] + "}") if vc_blocks else top_attrs
            raw_status = vc_attrs.get("status", "")
            st_m = re.fullmatch(r'"([^"$]+)"', raw_status)
            if st_m:
                st_val = st_m.group(1)
                if st_val == "Enabled":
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
                        metadata={"resource": f"{res_type}.{res_name}", "status": "Enabled"},
                        context=0,
                    )
                elif st_val in ("Suspended", "Disabled"):
                    collector.add(
                        domain="logging_monitoring",
                        prefix="BKP",
                        control_tags=["versioning_disabled"],
                        summary=f"S3 object versioning on `{res_name}` is `{st_val}`.",
                        signal="warning",
                        file_path=rel_path,
                        line_start=start,
                        line_end=end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"resource": f"{res_type}.{res_name}", "status": st_val},
                        context=0,
                    )
            elif raw_status:
                collector.add(
                    domain="logging_monitoring",
                    prefix="BKP",
                    control_tags=["backup_unresolved"],
                    summary=f"S3 versioning `{res_name}` uses non-literal `status = {raw_status}`.",
                    signal="warning",
                    file_path=rel_path,
                    line_start=start,
                    line_end=end,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"resource": f"{res_type}.{res_name}", "unresolved": True},
                    context=0,
                )

        # TLS Enforcement on Load Balancers / CloudFront / S3 Bucket Policy (S-2 & A-3 allowlist)
        elif res_type in ("aws_lb_listener", "aws_alb_listener", "aws_cloudfront_distribution", "aws_s3_bucket_policy"):
            if is_count_zero:
                continue
            if res_type in ("aws_lb_listener", "aws_alb_listener"):
                proto_raw = top_attrs.get("protocol", "").strip('"').upper()
                if proto_raw == "HTTP":
                    def_actions = _extract_nested_hcl_blocks(body, "default_action")
                    is_redirect = bool(def_actions) and all(
                        re.search(r'\btype[ \t]{0,16}=[ \t]{0,16}"redirect"', da, re.IGNORECASE)
                        for da in def_actions
                    )
                    if not is_redirect:
                        collector.add(
                            domain="iac_encryption_infra",
                            prefix="TLS",
                            control_tags=["plaintext_listener"],
                            summary=f"Plaintext HTTP listener `{res_type}.{res_name}` does not redirect to HTTPS.",
                            signal="risk",
                            file_path=rel_path,
                            line_start=start,
                            line_end=end,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"resource": f"{res_type}.{res_name}", "protocol": "HTTP"},
                            context=0,
                        )
                ssl_raw = top_attrs.get("ssl_policy")
                if ssl_raw is not None:
                    sm = re.fullmatch(r'"([^"$]+)"', ssl_raw)
                    if sm and _ALLOWED_ELB_TLS_POLICIES_RE.match(sm.group(1)):
                        collector.add(
                            domain="iac_encryption_infra",
                            prefix="TLS",
                            control_tags=["encryption_in_transit", "tls_enforced"],
                            summary=f"Infrastructure TLS policy configured on `{res_type}.{res_name}` (`{sm.group(1)}`).",
                            signal="positive",
                            file_path=rel_path,
                            line_start=start,
                            line_end=end,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"resource": f"{res_type}.{res_name}", "tls_policy": sm.group(1)},
                            context=0,
                        )
                    else:
                        collector.add(
                            domain="iac_encryption_infra",
                            prefix="TLS",
                            control_tags=["tls_policy_legacy"],
                            summary=f"Load balancer listener `{res_type}.{res_name}` uses legacy or non-literal `ssl_policy = {ssl_raw}`.",
                            signal="risk",
                            file_path=rel_path,
                            line_start=start,
                            line_end=end,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"resource": f"{res_type}.{res_name}", "tls_policy": ssl_raw},
                            context=0,
                        )

            elif res_type == "aws_cloudfront_distribution":
                if re.search(r'\bviewer_protocol_policy[ \t]{0,16}=[ \t]{0,16}"allow-all"', body, re.IGNORECASE):
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="TLS",
                        control_tags=["tls_policy_legacy"],
                        summary=f"CloudFront distribution `{res_name}` allows plaintext HTTP (`viewer_protocol_policy = \"allow-all\"`).",
                        signal="risk",
                        file_path=rel_path,
                        line_start=start,
                        line_end=end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"resource": f"{res_type}.{res_name}", "viewer_protocol_policy": "allow-all"},
                        context=0,
                    )
                mp_m = re.search(r'\bminimum_protocol_version[ \t]{0,16}=[ \t]{0,16}([^\n]+)', body)
                if mp_m:
                    mp_raw = mp_m.group(1).strip()
                    sm = re.fullmatch(r'"([^"$]+)"', mp_raw)
                    if sm and _ALLOWED_MIN_PROTOCOL_RE.match(sm.group(1)):
                        collector.add(
                            domain="iac_encryption_infra",
                            prefix="TLS",
                            control_tags=["encryption_in_transit", "tls_enforced"],
                            summary=f"CloudFront TLS minimum protocol configured on `{res_name}` (`{sm.group(1)}`).",
                            signal="positive",
                            file_path=rel_path,
                            line_start=start,
                            line_end=end,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"resource": f"{res_type}.{res_name}", "tls_policy": sm.group(1)},
                            context=0,
                        )
                    else:
                        collector.add(
                            domain="iac_encryption_infra",
                            prefix="TLS",
                            control_tags=["tls_policy_legacy"],
                            summary=f"CloudFront distribution `{res_name}` uses legacy or non-literal `minimum_protocol_version = {mp_raw}`.",
                            signal="risk",
                            file_path=rel_path,
                            line_start=start,
                            line_end=end,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"resource": f"{res_type}.{res_name}", "tls_policy": mp_raw},
                            context=0,
                        )

            elif res_type == "aws_s3_bucket_policy":
                if _has_secure_transport_deny_statement(body):
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="TLS",
                        control_tags=["encryption_in_transit", "tls_enforced"],
                        summary=f"S3 bucket policy `{res_name}` denies non-HTTPS requests (`aws:SecureTransport = false`).",
                        signal="positive",
                        file_path=rel_path,
                        line_start=start,
                        line_end=end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"resource": f"{res_type}.{res_name}", "tls_policy": "aws:SecureTransport Deny"},
                        context=0,
                    )

        # CloudWatch Log Group / CloudTrail Retention (>= 30 days required; quoted int accepted; non-literal blocks) (A-3)
        elif res_type in ("aws_cloudwatch_log_group", "aws_cloudtrail"):
            if is_count_zero:
                continue
            ret_raw = top_attrs.get("retention_in_days")
            name_raw = top_attrs.get("name", "")
            nm = re.fullmatch(r'"([^"]+)"', name_raw)
            lg_name = nm.group(1) if nm else res_name
            if ret_raw is not None:
                ret_m = re.fullmatch(r'"?(\d+)"?', ret_raw)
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
                        control_tags=["log_retention_unresolved"],
                        summary=f"Log group `{lg_name}` sets non-literal `retention_in_days = {ret_raw}`.",
                        signal="warning",
                        file_path=rel_path,
                        line_start=start,
                        line_end=end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={
                            "resource": f"{res_type}.{res_name}",
                            "log_group_name": lg_name,
                            "unresolved": True,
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

        # Security Group Check (aws_security_group + aws_default_security_group) (A-3)
        elif res_type in ("aws_security_group", "aws_default_security_group"):
            if is_count_zero:
                continue
            ingress_blocks = _extract_nested_hcl_blocks(body, "ingress")
            open_findings: list[str] = []
            unresolved_findings: list[str] = []
            non_web_findings: list[str] = []

            if re.search(r'\bdynamic[ \t]{1,16}"ingress"[ \t]{0,16}\{', body):
                unresolved_findings.append('dynamic "ingress" block')
            if "ingress" in top_attrs:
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
                    summary=f"Security group `{res_name}` exposes {', '.join(open_findings)} to open-world CIDR.",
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
                        "to open-world CIDR."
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
                        "no open-world CIDR exposure on ports other than 80/443."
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

        # Standalone SG ingress rules: detect risks & unresolved (never emit positive network_sg_restricted) (A-3)
        elif res_type in ("aws_security_group_rule", "aws_vpc_security_group_ingress_rule"):
            if is_count_zero:
                continue
            is_ingress = res_type == "aws_vpc_security_group_ingress_rule" or bool(
                re.search(r'\btype[ \t]{0,16}=[ \t]{0,16}"ingress"', body, re.IGNORECASE)
            )
            if is_ingress:
                status, detail = _inspect_ingress_rule(body)
                if status == "risk":
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="NET",
                        control_tags=["unrestricted_admin_ingress"],
                        summary=f"Security group rule `{res_name}` exposes {detail} to open-world CIDR.",
                        signal="risk",
                        file_path=rel_path,
                        line_start=start,
                        line_end=end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"resource": f"{res_type}.{res_name}", "exposed": [detail]},
                        context=0,
                    )
                elif status == "unresolved":
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="NET",
                        control_tags=["security_group_unresolved_ingress"],
                        summary=f"Standalone ingress rule `{res_type}.{res_name}` has unresolved attribute ({detail}).",
                        signal="warning",
                        file_path=rel_path,
                        line_start=start,
                        line_end=end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"resource": f"{res_type}.{res_name}", "unresolved": [detail]},
                        context=0,
                    )
                elif status == "non_web_open":
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="NET",
                        control_tags=["unrestricted_non_web_ingress"],
                        summary=f"Standalone ingress rule `{res_type}.{res_name}` exposes non-web {detail} to open-world CIDR.",
                        signal="warning",
                        file_path=rel_path,
                        line_start=start,
                        line_end=end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"resource": f"{res_type}.{res_name}", "exposed": [detail]},
                        context=0,
                    )

        # Unsupported GCP/Azure firewall rules halt AP-20 (A-3)
        elif res_type in ("google_compute_firewall", "azurerm_network_security_rule"):
            if is_count_zero:
                continue
            collector.add(
                domain="iac_encryption_infra",
                prefix="NET",
                control_tags=["network_rule_unsupported_type"],
                summary=f"Firewall resource `{res_type}.{res_name}` is not statically verified by Aegis-Prep; manual review required.",
                signal="warning",
                file_path=rel_path,
                line_start=start,
                line_end=end,
                file_sha256=file_sha256,
                lines=lines,
                metadata={"resource": f"{res_type}.{res_name}"},
                context=0,
            )


def _analyze_json_mcp_file(
    rel_path: str,
    content: str,
    lines: list[str],
    file_sha256: str,
    collector: _FactCollector,
) -> bool:
    """Detect MCP tool schemas in JSON configuration files (e.g., mcp.json, tools.json).

    Returns True if JSON parsed cleanly (or was non-MCP JSON), False on RecursionError / int-str ValueError (A-9).
    """
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return True
    except (RecursionError, ValueError):
        return False
    if not isinstance(data, dict):
        return True
    tools = data.get("tools")
    if not isinstance(tools, list):
        return True

    # Single-pass line lookup map for O(T + L) runtime (A-8)
    name_to_line: dict[str, int] = {}
    for idx, line in enumerate(lines, start=1):
        for nm in re.finditer(r'"name"\s*:\s*"((?:[^"\\]|\\.)*)"', line):
            t_key = nm.group(1)
            if t_key not in name_to_line:
                name_to_line[t_key] = idx

    for tool in tools:
        if not isinstance(tool, dict):
            continue
        raw_name = str(tool.get("name", "unnamed_tool"))
        name = _sanitize_utf8(raw_name)
        ann = tool.get("annotations") if isinstance(tool.get("annotations"), dict) else {}
        ro_raw = ann.get("readOnlyHint", tool.get("readOnlyHint"))
        destr_raw = ann.get("destructiveHint", tool.get("destructiveHint"))
        ro = ro_raw if isinstance(ro_raw, bool) else None
        destr = destr_raw if isinstance(destr_raw, bool) else None
        schema_obj = tool.get("inputSchema")
        has_schema = isinstance(schema_obj, dict) and len(schema_obj) > 0

        line_no = name_to_line.get(raw_name, 1)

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
    return True


_NORM_CATALOG: dict[str, tuple[str, tuple[str, str, str]]] = {
    _normalize_pkg_name(k): (k, v) for k, v in SUBPROCESSOR_CATALOG.items()
}


def _extract_dep_name_from_spec(spec: str) -> str:
    """Extract normalized package name from a PEP 508 dependency specifier."""
    s = spec.strip()
    if not s or s.startswith("#") or s.startswith("-"):
        return ""
    raw = re.split(r"[=<>!~\[;\s@]", s, maxsplit=1)[0].strip()
    return raw


def _extract_subprocessors_from_manifest(
    rel_path: str,
    file_name: str,
    content: str,
    lines: list[str],
    file_sha256: str,
    subprocessors: list[Subprocessor],
    collector: _FactCollector,
    *,
    unclassified_pkgs: set[str] | None = None,
) -> bool:
    """Extract third-party AI/Cloud/DB/Observability SDKs from dependency manifests (A-12).

    Returns False if a manifest triggers RecursionError / int-limit ValueError (A-9).
    """
    found_in_file: list[tuple[str, int, tuple[str, str, str]]] = []
    seen_pkgs_in_file: set[str] = set()

    def _find_pkg_line(raw_pkg: str) -> int:
        pat = re.compile(rf'(?:["\']|^)[ \t]*{re.escape(raw_pkg)}(?:[=<>!~\[\s"\'@]|$)', re.IGNORECASE)
        for idx, line in enumerate(lines, start=1):
            if pat.search(line):
                return idx
        return 1

    def _record_manifest_pkg(raw_pkg: str, line_no: int) -> None:
        if not raw_pkg:
            return
        norm = _normalize_pkg_name(raw_pkg)
        if norm in ("python", ""):
            return
        if norm in _NORM_CATALOG:
            canon_pkg, meta = _NORM_CATALOG[norm]
            if canon_pkg not in seen_pkgs_in_file:
                seen_pkgs_in_file.add(canon_pkg)
                found_in_file.append((canon_pkg, line_no, meta))
        elif unclassified_pkgs is not None:
            unclassified_pkgs.add(norm)

    if file_name == "requirements.txt" or (file_name.startswith("requirements") and file_name.endswith(".txt")):
        for idx, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("-"):
                continue
            raw_pkg = _extract_dep_name_from_spec(stripped)
            _record_manifest_pkg(raw_pkg, idx)

    elif file_name == "pyproject.toml":
        try:
            toml_data = tomllib.loads(content)
        except tomllib.TOMLDecodeError:
            toml_data = {}
        except (RecursionError, ValueError):
            return False

        dep_specs: list[str] = []
        if isinstance(toml_data, dict):
            proj = toml_data.get("project")
            if isinstance(proj, dict):
                deps_list = proj.get("dependencies")
                if isinstance(deps_list, list):
                    dep_specs.extend(str(d) for d in deps_list if isinstance(d, str))
                opt_deps = proj.get("optional-dependencies")
                if isinstance(opt_deps, dict):
                    for grp_deps in opt_deps.values():
                        if isinstance(grp_deps, list):
                            dep_specs.extend(str(d) for d in grp_deps if isinstance(d, str))
            dep_groups = toml_data.get("dependency-groups")
            if isinstance(dep_groups, dict):
                for grp_deps in dep_groups.values():
                    if isinstance(grp_deps, list):
                        dep_specs.extend(str(d) for d in grp_deps if isinstance(d, str))
            poetry = toml_data.get("tool", {}).get("poetry") if isinstance(toml_data.get("tool"), dict) else None
            if isinstance(poetry, dict):
                p_deps = poetry.get("dependencies")
                if isinstance(p_deps, dict):
                    dep_specs.extend(str(k) for k in p_deps.keys())
                p_groups = poetry.get("group")
                if isinstance(p_groups, dict):
                    for grp in p_groups.values():
                        if isinstance(grp, dict) and isinstance(grp.get("dependencies"), dict):
                            dep_specs.extend(str(k) for k in grp["dependencies"].keys())

        for spec in dep_specs:
            raw_pkg = _extract_dep_name_from_spec(spec)
            if raw_pkg:
                _record_manifest_pkg(raw_pkg, _find_pkg_line(raw_pkg))

    elif file_name == "package.json":
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            data = {}
        except (RecursionError, ValueError):
            return False
        deps: dict[str, Any] = {}
        if isinstance(data, dict):
            for section in ("dependencies", "devDependencies", "peerDependencies"):
                sec = data.get(section)
                if isinstance(sec, dict):
                    deps.update(sec)
        for pkg_name in sorted(deps.keys()):
            _record_manifest_pkg(pkg_name, _find_pkg_line(pkg_name))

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
    return True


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
    prod_py_defs: dict[str, bool] = {}
    tf_repo_state: dict[str, Any] = {
        "has_external_sg_rules": False,
        "s3_buckets": [],
        "covered_s3_refs": set(),
        "account_public_access_block": False,
    }

    code_files_scanned: list[tuple[str, str]] = []
    skipped_large_files: list[str] = []
    parse_failed_files: list[str] = []
    unreadable_files: list[str] = []
    excluded_dirs_count = 0
    excluded_dir_names: set[str] = set()
    truncated_lines_count = 0
    truncated_files_count = 0
    unclassified_manifest_pkgs: set[str] = set()
    manifest_raw_entries: list[tuple[bytes, str]] = []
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
                excluded_dirs_count += 1
                excluded_dir_names.add(_sanitize_utf8(d))
                continue
            dpath = Path(dirpath) / d
            try:
                dst = os.lstat(dpath)
            except OSError:
                unreadable_files.append(_sanitize_utf8(dpath.relative_to(root).as_posix()))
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
        raw_rel_path = fpath.relative_to(root).as_posix()
        rel_path = _sanitize_utf8(raw_rel_path)
        try:
            st = os.lstat(fpath)
        except OSError:
            unreadable_files.append(rel_path)
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            skipped_non_regular_files += 1
            continue
        if st.st_size > MAX_FILE_BYTES:
            skipped_large_files.append(rel_path)
            continue
        try:
            raw = fpath.read_bytes()
        except OSError:
            unreadable_files.append(rel_path)
            continue
        if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
            utf16_files_skipped += 1
            continue
        if _is_probably_binary(raw):
            binary_files_skipped += 1
            continue

        file_sha256 = _sha256_bytes(raw)
        file_hashes[rel_path] = file_sha256
        manifest_raw_entries.append((os.fsencode(raw_rel_path), file_sha256))

        # Strip UTF-8 BOM before AST/static analysis; truncate ultra-long lines (>20k chars) for regex safety (A-7)
        text = raw.decode("utf-8-sig", errors="replace")
        raw_lines = text.splitlines()
        file_truncated = 0
        lines: list[str] = []
        for l_idx, ln in enumerate(raw_lines, start=1):
            if len(ln) > max_line_chars:
                file_truncated += 1
                # Pre-truncation high-confidence secret scan past column 20,000 (A-7)
                tail_matches = extract_secret_matches(
                    ln[max_line_chars - 64 :],
                    high_confidence_only=True,
                    allow_unquoted_env=False,
                )
                if tail_matches:
                    t_names = list(dict.fromkeys(m[0] for m in tail_matches))
                    total_hardcoded_secrets += 1
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="SEC",
                        control_tags=["hardcoded_secret_detected"],
                        summary=(
                            f"Potential hardcoded credential pattern ({', '.join(t_names)}) detected "
                            f"past column {max_line_chars} at `{rel_path}:{l_idx}` (redacted to {REDACTED_TOKEN})."
                        ),
                        signal="risk",
                        file_path=rel_path,
                        line_start=l_idx,
                        line_end=l_idx,
                        file_sha256=file_sha256,
                        lines=[],
                        metadata={"secret_types": t_names, "truncated_tail": True},
                        require_redaction=True,
                        snippet_override="[Truncated line secret omitted]",
                    )
                lines.append(ln[:max_line_chars])
            else:
                lines.append(ln)
        if file_truncated:
            truncated_lines_count += file_truncated
            truncated_files_count += 1
        safe_text = "\n".join(lines) if file_truncated else text
        fname = _sanitize_utf8(fpath.name)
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
                prod_py_defs=None if exclude_positive else prod_py_defs,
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

        # Dockerfile / Containerfile analysis (A-4)
        elif _is_dockerfile_name(fname):
            _analyze_dockerfile(rel_path, lines, file_sha256, active_collector)

        # Terraform analysis (.tf and unsupported .tf.json) (S-4)
        elif suffix == ".tf":
            _analyze_terraform_file(
                rel_path,
                lines,
                file_sha256,
                active_collector,
                tf_repo_state=None if exclude_positive else tf_repo_state,
            )
        elif fname.lower().endswith(".tf.json"):
            collector.add(
                domain="iac_encryption_infra",
                prefix="IAC",
                control_tags=["terraform_json_unsupported"],
                summary=f"Terraform JSON file `{rel_path}` is not statically parsed by Aegis-Prep; IaC questions halted for manual review.",
                signal="warning",
                file_path=rel_path,
                line_start=1,
                line_end=min(len(lines), 5) if lines else 1,
                file_sha256=file_sha256,
                lines=lines,
                metadata={"unsupported_format": ".tf.json"},
                context=0,
            )

        # JSON MCP / package.json analysis (tracked production only)
        elif not exclude_positive and suffix == ".json":
            if fname == "package.json":
                ok = _extract_subprocessors_from_manifest(
                    rel_path,
                    fname,
                    text,
                    lines,
                    file_sha256,
                    subprocessors,
                    collector,
                    unclassified_pkgs=unclassified_manifest_pkgs,
                )
                if not ok:
                    parse_failed_files.append(rel_path)
            else:
                ok = _analyze_json_mcp_file(rel_path, text, lines, file_sha256, collector)
                if not ok:
                    parse_failed_files.append(rel_path)

        # Python dependency manifests (tracked production only)
        elif not exclude_positive and (
            fname in ("requirements.txt", "pyproject.toml")
            or (fname.startswith("requirements") and fname.endswith(".txt"))
        ):
            ok = _extract_subprocessors_from_manifest(
                rel_path,
                fname,
                text,
                lines,
                file_sha256,
                subprocessors,
                collector,
                unclassified_pkgs=unclassified_manifest_pkgs,
            )
            if not ok:
                parse_failed_files.append(rel_path)

    # S-3 post-pass: downgrade RBAC guard facts that neither resolve to an authz library nor to a non-trivial prod def
    for fact in collector.facts:
        if "rbac_enforced" in fact.control_tags and fact.signal == "positive":
            is_auth_lib = bool(fact.metadata.get("rbac_auth_lib"))
            rbac_short = str(fact.metadata.get("rbac_short", ""))
            if not is_auth_lib and not prod_py_defs.get(rbac_short, False):
                fact.control_tags = ["rbac_guard_unresolved"]
                fact.signal = "info"
                fact.summary = (
                    f"RBAC guard reference `{fact.metadata.get('rbac_call', rbac_short)}` could not be resolved "
                    "to a non-trivial production definition or known authorization library."
                )

    # A-3 post-pass: repo-wide external SG rules or Terraform modules suppress positive inline network_sg_restricted
    if tf_repo_state["has_external_sg_rules"]:
        for fact in collector.facts:
            if "network_sg_restricted" in fact.control_tags:
                fact.control_tags = ["network_sg_external_rules_present"]
                fact.signal = "info"
                fact.summary += " (Standalone SG rule resources or Terraform modules exist elsewhere in the repository.)"

    # S-5 post-pass: every aws_s3_bucket must be covered by a complete public access block (unless account-level block exists)
    if tf_repo_state["s3_buckets"] and not tf_repo_state["account_public_access_block"]:
        covered_refs: set[str] = tf_repo_state["covered_s3_refs"]
        for b_res_name, b_lit_name, b_rel, b_start, b_end, b_sha, b_lines in tf_repo_state["s3_buckets"]:
            expected_refs = {
                f"aws_s3_bucket.{b_res_name}.id",
                f"aws_s3_bucket.{b_res_name}.bucket",
                f"aws_s3_bucket.{b_res_name}.arn",
            }
            if b_lit_name:
                expected_refs.add(f'"{b_lit_name}"')
                expected_refs.add(b_lit_name)
            if not any(ref in covered_refs for ref in expected_refs):
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="IAC",
                    control_tags=["public_access_bucket_uncovered"],
                    summary=f"S3 bucket `aws_s3_bucket.{b_res_name}` has no matching complete `aws_s3_bucket_public_access_block`.",
                    signal="warning",
                    file_path=b_rel,
                    line_start=b_start,
                    line_end=b_end,
                    file_sha256=b_sha,
                    lines=b_lines,
                    metadata={"resource": f"aws_s3_bucket.{b_res_name}"},
                    context=0,
                )

    # Compute deterministic manifest SHA-256 over raw filesystem-encoded paths (A-5: identical for UTF-8, safe for non-UTF-8)
    manifest_bytes = b"\n".join(raw_p + b":" + h.encode("ascii") for raw_p, h in sorted(manifest_raw_entries))
    manifest_sha256 = _sha256_bytes(manifest_bytes)

    # A-7 / D17: Truncated lines or unreadable files halt secret-absence claims (AP-04)
    if truncated_lines_count > 0 or unreadable_files:
        collector.add(
            domain="iac_encryption_infra",
            prefix="SEC",
            control_tags=["scan_coverage_incomplete_for_secrets"],
            summary=(
                f"Incomplete secret scan coverage ({truncated_lines_count} truncated line(s) >{max_line_chars} chars "
                f"across {truncated_files_count} file(s), {len(unreadable_files)} unreadable file(s)); AP-04 halted."
            ),
            signal="warning",
            file_path="",
            line_start=0,
            line_end=0,
            file_sha256=manifest_sha256,
            lines=[],
            metadata={
                "scan_level": True,
                "truncated_lines_count": truncated_lines_count,
                "truncated_files_count": truncated_files_count,
                "unreadable_files_count": len(unreadable_files),
            },
            context=0,
            snippet_override="",
        )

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
        schema_version="2.1.0",
        tool={
            "name": "aegis-prep",
            "version": __version__,
            "mode": "deterministic_static_analysis",
            "source_snippets_embedded": False,
        },
        scanned_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        repository={
            "name": _sanitize_utf8(root.name),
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
            "unclassified_manifest_packages_count": len(unclassified_manifest_pkgs),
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
            "truncated_lines_count": truncated_lines_count,
            "truncated_files_count": truncated_files_count,
            "unreadable_files_count": len(unreadable_files),
            "unreadable_files": unreadable_files[:20],
            "excluded_dirs_count": excluded_dirs_count,
            "excluded_dir_names": sorted(excluded_dir_names)[:20],
        },
    )
