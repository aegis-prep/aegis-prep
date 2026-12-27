"""Deterministic static fact extractor for local Git repositories.

Local-only, snippet-free by default: operates 100% locally on disk, produces structured AST/IaC/manifest
facts with SHA-256 file hashes and line numbers, and masks known secret patterns in optional snippets.
"""

from __future__ import annotations

import ast
from bisect import bisect_right
import hashlib
import ipaddress
import json
import os
import posixpath
import re
import stat
import subprocess
import tomllib
from collections import ChainMap, Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence

from aegis_prep import __version__
from aegis_prep.models import Fact, ScanResult, Subprocessor
from aegis_prep.redactor import (
    REDACTED_TOKEN,
    _is_placeholder as _redactor_is_placeholder,
    detect_high_confidence_secret_matches,
    detect_secret_matches,
    extract_secret_matches,
    find_pem_private_key_lines,
    find_secret_env_continuation_lines,
    find_tf_secret_var_default_lines,
    is_secret_env_var_name as _is_secret_env_var_name,
    redact_all_string_literals,
    redact_path_for_output,
    redact_snippet_line,
    redact_text,
)

_WITHHELD_HASH_LABEL = "withheld (secret-bearing file)"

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
        ".devcontainer",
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


_NON_DOCKERFILE_EXTS: tuple[str, ...] = (
    ".yml",
    ".yaml",
    ".json",
    ".sh",
    ".py",
    ".md",
    ".toml",
)

# Extensions that may contain a real Dockerfile / template (e.g. Dockerfile.prod.txt, Dockerfile.tmpl, Dockerfile.j2):
# evaluate as a Dockerfile only when at least one `FROM` line is present (R7-30).
_FROM_REQUIRED_DOCKERFILE_EXTS: tuple[str, ...] = (
    ".txt",
    ".j2",
    ".tmpl",
    ".template",
    ".go",
    ".rs",
    ".ts",
    ".js",
    ".bash",
    ".mdx",
)


def _is_dockerfile_name(fname: str) -> bool:
    """Case-insensitive Dockerfile / Containerfile filename matcher (A-4, R6-1, R7-19)."""
    low = fname.lower()
    if low == ".dockerignore" or low.endswith(".dockerignore") or low.endswith(_NON_DOCKERFILE_EXTS):
        return False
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
    "api.perplexity.ai",
    "api.fireworks.ai",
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
    # R6-37: Block promisor remote lazy-fetch and protocol helper execution under --trust-git
    env["GIT_ALLOW_PROTOCOL"] = "none"
    env["GIT_NO_LAZY_FETCH"] = "1"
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
            if not trust_git:
                # Worktree / submodule gitdir pointer or symlink: do NOT follow without --trust-git
                return "GITDIR_POINTER_NOT_FOLLOWED", "N/A", None
            # R5-48: When --trust-git is explicitly set, resolve worktree/submodule metadata via hardened git
            rev_head = _run_safe_git(root, ["rev-parse", "HEAD"])
            rev_br = _run_safe_git(root, ["rev-parse", "--abbrev-ref", "HEAD"])
            commit = (
                rev_head.stdout.decode("utf-8", errors="replace").strip()
                if rev_head is not None and rev_head.returncode == 0
                else "UNTRACKED_NO_GIT"
            )
            branch = (
                rev_br.stdout.decode("utf-8", errors="replace").strip()
                if rev_br is not None and rev_br.returncode == 0
                else "N/A"
            )
            st = _run_safe_git(root, ["status", "--porcelain"])
            git_dirty = bool(st.stdout.decode("utf-8", errors="replace").strip()) if st is not None and st.returncode == 0 else None
            return commit, branch, git_dirty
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
    tf_secret_default_lines: set[int] | None = None,
    env_cont_lines: set[int] | None = None,
    secret_protected_lines: set[int] | None = None,
    line_cache: dict[tuple[int, bool, bool, bool], tuple[str, int]] | None = None,
    is_config_file: bool = False,
) -> tuple[str, int]:
    """Extract a 1-indexed line range with small context window, withholding PEM & secret-adjacent lines (R6-34, R11-8)."""
    idx_start = max(0, line_start - 1 - context)
    idx_end = min(len(lines), line_end + context)
    resolved_pem_lines = pem_lines if pem_lines is not None else find_pem_private_key_lines(lines)
    resolved_tf_lines = tf_secret_default_lines if tf_secret_default_lines is not None else set()
    resolved_env_cont = env_cont_lines if env_cont_lines is not None else set()
    resolved_protected = secret_protected_lines if secret_protected_lines is not None else set()

    # Omit PEM/PGP key lines (S-8/R5-46) and lines at/adjacent to detected secrets (R6-34), then redact remaining lines
    redacted_lines: list[str] = []
    total_redactions = 0
    for abs_idx in range(idx_start, idx_end):
        if abs_idx in resolved_pem_lines:
            redacted_lines.append("[PEM private key omitted]")
            total_redactions += 1
            continue
        if abs_idx in resolved_protected:
            redacted_lines.append("[line withheld: adjacent to a detected credential]")
            total_redactions += 1
            continue
        is_tf_def = abs_idx in resolved_tf_lines
        is_env_cont = abs_idx in resolved_env_cont
        cache_key = (abs_idx, is_config_file, is_tf_def, is_env_cont)
        if line_cache is not None and cache_key in line_cache:
            clean_line, cnt = line_cache[cache_key]
        else:
            raw_line = lines[abs_idx]
            clean_line, cnt = redact_snippet_line(
                raw_line, is_config_file=is_config_file, is_tf_secret_default=is_tf_def
            )
            if is_env_cont:
                clean_line, c_cont = redact_all_string_literals(clean_line)
                cnt += c_cont
            if line_cache is not None:
                line_cache[cache_key] = (clean_line, cnt)
        total_redactions += cnt
        if explicit_secrets:
            for secret_val in explicit_secrets:
                if secret_val and secret_val != REDACTED_TOKEN and secret_val in clean_line:
                    occurrences = clean_line.count(secret_val)
                    clean_line = clean_line.replace(secret_val, REDACTED_TOKEN)
                    total_redactions += occurrences
        redacted_lines.append(clean_line)

    # Multi-line pass only needed when window has >1 line (avoids re-running regexes on 20k single-line JSON!)
    if len(redacted_lines) > 1:
        joined_raw = "\n".join(redacted_lines)
        joined_clean, multi_cnt = redact_text(joined_raw, skip_placeholders=False)
        total_redactions += multi_cnt
        final_lines = joined_clean.splitlines() if joined_clean else []
    else:
        final_lines = redacted_lines
    numbered = [f"{idx_start + i + 1:>4} | {ln}" for i, ln in enumerate(final_lines)]
    return "\n".join(numbered), total_redactions


class _FactCollector:
    """Builds uniquely numbered, redacted Fact records."""

    def __init__(self, *, include_snippets: bool = True) -> None:
        self.facts: list[Fact] = []
        self._counters: dict[str, int] = {}
        self.total_redactions: int = 0
        self._include_snippets = include_snippets
        # R6-33: Key per-file snippet caches strictly by file_path (NEVER by CPython id(lines)!)
        self._cache_file_key: str | None = None
        self._pem_cache_lines: set[int] = set()
        self._tf_secret_cache_lines: set[int] = set()
        self._env_cont_cache_lines: set[int] = set()
        self._line_redact_cache: dict[tuple[int, bool, bool, bool], tuple[str, int]] = {}
        self._summary_redact_cache: dict[str, tuple[str, int]] = {}
        # R6-34: Per-file 0-indexed lines within +/-2 of any detected hardcoded credential
        self._secret_protected_by_file: dict[str, set[int]] = {}
        # R11-25: Track only facts with non-withheld snippet text per file so `mark_secret_lines` stays O(1) when snippets are withheld
        self._scrubbable_facts_by_file: dict[str, list[Fact]] = {}

    def reset_file_cache(self) -> None:
        """Explicitly clear per-file snippet caches before moving to the next file (R6-33)."""
        self._cache_file_key = None
        self._pem_cache_lines = set()
        self._tf_secret_cache_lines = set()
        self._env_cont_cache_lines = set()
        self._line_redact_cache.clear()

    def mark_secret_lines(self, file_path: str, line_start: int, line_end: int, radius: int = 2) -> None:
        """R6-34 & R7-25: Mark 0-indexed lines at and adjacent to a detected credential/fallback and retroactively scrub earlier facts."""
        if not file_path or line_start <= 0:
            return
        bucket = self._secret_protected_by_file.setdefault(file_path, set())
        lo = max(0, line_start - 1 - radius)
        hi = max(lo, line_end - 1 + radius)
        newly_added = set(range(lo, hi + 1)) - bucket
        if not newly_added:
            return
        bucket.update(newly_added)
        if not self._include_snippets:
            return
        # Retroactively scrub any already-emitted non-withheld fact snippet in the same file overlapping newly protected lines
        for prev_f in self._scrubbable_facts_by_file.get(file_path, ()):
            if not prev_f.redacted_snippet or prev_f.redacted_snippet.startswith("["):
                continue
            changed = False
            new_lines: list[str] = []
            for s_ln in prev_f.redacted_snippet.splitlines():
                m_ln = re.match(r"^\s*(\d+)\s+\|", s_ln)
                if m_ln and (int(m_ln.group(1)) - 1) in bucket:
                    new_lines.append(f"{int(m_ln.group(1)):4d} | [line withheld: adjacent to detected credential]")
                    changed = True
                else:
                    new_lines.append(s_ln)
            if changed:
                prev_f.redacted_snippet = "\n".join(new_lines)
                prev_f.snippet_sha256 = _sha256_text(prev_f.redacted_snippet)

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
        extra_secret_lines: list[int] | None = None,
    ) -> Fact:
        self._counters[prefix] = self._counters.get(prefix, 0) + 1
        fact_id = f"FACT-{prefix}-{self._counters[prefix]:03d}"
        cached_sum = self._summary_redact_cache.get(summary)
        if cached_sum is not None:
            safe_summary, summary_redactions = cached_sum
        else:
            safe_summary, summary_redactions = redact_text(summary)
            if len(self._summary_redact_cache) < 2048:
                self._summary_redact_cache[summary] = (safe_summary, summary_redactions)
        safe_metadata, meta_redactions = _redact_metadata(metadata or {}) if metadata else ({}, 0)
        is_secret_fact = "hardcoded_secret_detected" in control_tags or "env_secret_literal_fallback" in control_tags
        if is_secret_fact and file_path and line_start > 0:
            self.mark_secret_lines(file_path, line_start, max(line_start, line_end))
            for eln in extra_secret_lines or ():
                if eln > 0:
                    self.mark_secret_lines(file_path, eln, eln)

        if not self._include_snippets and not require_redaction:
            # R5-43 & R5-50: Skip snippet construction & hashing when snippets are omitted
            redacted_snippet = ""
            snippet_redactions = 0
            snippet_sha: str | None = None
        elif snippet_override is not None:
            redacted_snippet = snippet_override if self._include_snippets else ""
            snippet_redactions = 1 if require_redaction else 0
            snippet_sha = _sha256_text(redacted_snippet) if self._include_snippets else None
        elif is_secret_fact:
            # R6-34: Never emit raw source text on hardcoded_secret_detected facts even under --include-snippets
            span_n = max(1, (min(len(lines), line_end + context) - max(0, line_start - 1 - context))) if lines else max(1, line_end - line_start + 1)
            redacted_snippet = (
                f"[snippet withheld: {span_n} line(s) around a detected credential]"
                if self._include_snippets
                else ""
            )
            snippet_redactions = max(1, len(explicit_secrets or ()))
            snippet_sha = _sha256_text(redacted_snippet) if self._include_snippets else None
        else:
            if self._cache_file_key != file_path:
                self._cache_file_key = file_path
                self._pem_cache_lines = find_pem_private_key_lines(lines)
                self._tf_secret_cache_lines = (
                    find_tf_secret_var_default_lines(lines) if file_path.endswith(".tf") else set()
                )
                self._env_cont_cache_lines = find_secret_env_continuation_lines(lines)
                self._line_redact_cache.clear()
            raw_snippet, snippet_redactions = _extract_snippet(
                lines,
                line_start,
                line_end,
                context=context,
                explicit_secrets=explicit_secrets,
                pem_lines=self._pem_cache_lines,
                tf_secret_default_lines=self._tf_secret_cache_lines,
                env_cont_lines=self._env_cont_cache_lines,
                secret_protected_lines=self._secret_protected_by_file.get(file_path),
                line_cache=self._line_redact_cache,
                is_config_file=_classify_secret_file_kind(file_path)[0],
            )
            if self._include_snippets:
                redacted_snippet = raw_snippet
                snippet_sha = _sha256_text(redacted_snippet)
            else:
                redacted_snippet = ""
                snippet_sha = None
        redactions = summary_redactions + meta_redactions + snippet_redactions
        if require_redaction and redactions == 0:
            # R6-34: Fail-safe invariant — withhold entire snippet instead of crashing the scan
            span_n = max(1, line_end - line_start + 1)
            redacted_snippet = (
                f"[snippet withheld: {span_n} line(s) around a detected credential]"
                if self._include_snippets
                else ""
            )
            snippet_sha = _sha256_text(redacted_snippet) if self._include_snippets else None
            redactions = 1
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
            snippet_sha256=snippet_sha,
            redacted_snippet=redacted_snippet,
            redactions_applied=redactions,
            metadata=safe_metadata,
        )
        self.facts.append(fact)
        if self._include_snippets and file_path and redacted_snippet and not redacted_snippet.startswith("["):
            self._scrubbable_facts_by_file.setdefault(file_path, []).append(fact)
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


_JS_TS_CAST_KW_RE = re.compile(r"[ \t]+(?:as|satisfies)[ \t]+")


def _strip_js_ts_casts(expr: str) -> str:
    """Strip outer whitespace and simple trailing TS `as ...` / `satisfies ...` casts at depth 0."""
    s = expr.strip()
    while s.startswith("(") and s.endswith(")"):
        # Verify the opening paren matches the final closing paren
        depth = 0
        in_str: str | None = None
        balanced_wrap = True
        for i, ch in enumerate(s):
            if in_str:
                if ch == "\\" and i + 1 < len(s):
                    continue
                if ch == in_str:
                    in_str = None
            else:
                if ch in ("'", '"', "`"):
                    in_str = ch
                elif ch == "(":
                    depth += 1
                elif ch == ")":
                    depth -= 1
                    if depth == 0 and i < len(s) - 1:
                        balanced_wrap = False
                        break
        if balanced_wrap and depth == 0:
            s = s[1:-1].strip()
        else:
            break
    # Fast path (R11-12): skip depth scan when neither `as` nor `satisfies` appears anywhere in `s`
    if "as" not in s and "satisfies" not in s:
        return s
    # Strip top-level trailing `as const` / `as Type` / `satisfies Type`
    depth = 0
    in_str = None
    i = 0
    while i < len(s):
        ch = s[i]
        if in_str:
            if ch == "\\" and i + 1 < len(s):
                i += 2
                continue
            if ch == in_str:
                in_str = None
        else:
            if ch in ("'", '"', "`"):
                in_str = ch
            elif ch in "{[(":
                depth += 1
            elif ch in "}])":
                depth = max(0, depth - 1)
            elif depth == 0 and i > 0 and ch in " \t":
                if _JS_TS_CAST_KW_RE.match(s, i):
                    return s[:i].strip()
        i += 1
    return s


def _line_start_offsets_strict(text: str) -> list[int]:
    """R9-28: Compute 1-based line start character offsets splitting strictly on `\\n` (never `\\f` or U+2028)."""
    offs: list[int] = [0]
    pos = 0
    while True:
        nl = text.find("\n", pos)
        if nl == -1:
            break
        pos = nl + 1
        offs.append(pos)
    return offs


def _extract_js_const_bindings(code_no_comments: str) -> dict[str, list[tuple[int, str]]]:
    """Extract all `const`/`let`/`var` bindings in a JS/TS file as {name: [(line_no, rhs_expr), ...]} (R5-1)."""
    bindings: dict[str, list[tuple[int, str]]] = {}
    decl_re = re.compile(
        r"(?:^|[;\n])[ \t]*(?:export[ \t]+)?(?:const|let|var)[ \t]+([A-Za-z_$][\w$]*)"
        r"(?:[ \t]*:[ \t]*[^=\n;{}()]+?)?[ \t]*=[ \t]*"
    )
    n = len(code_no_comments)
    _ln_offs = _line_start_offsets_strict(code_no_comments)
    for m in decl_re.finditer(code_no_comments):
        var_name = m.group(1)
        start = m.end()
        if start >= n:
            continue
        # Skip `==` or `=>`
        if code_no_comments[start] in ("=", ">"):
            continue
        ln_no = bisect_right(_ln_offs, m.start()) if _ln_offs else 1
        depth_b = 0
        depth_k = 0
        depth_p = 0
        in_str: str | None = None
        i = start
        end_pos = n
        limit = min(n, start + 20_000)
        while i < limit:
            ch = code_no_comments[i]
            if in_str:
                if ch == "\\" and i + 1 < limit:
                    i += 2
                    continue
                if ch == in_str:
                    in_str = None
            else:
                if ch in ("'", '"', "`"):
                    in_str = ch
                elif ch == "{":
                    depth_b += 1
                elif ch == "}":
                    if depth_b == 0:
                        end_pos = i
                        break
                    depth_b -= 1
                elif ch == "[":
                    depth_k += 1
                elif ch == "]":
                    if depth_k == 0:
                        end_pos = i
                        break
                    depth_k -= 1
                elif ch == "(":
                    depth_p += 1
                elif ch == ")":
                    if depth_p == 0:
                        end_pos = i
                        break
                    depth_p -= 1
                elif depth_b == 0 and depth_k == 0 and depth_p == 0:
                    if ch == ";":
                        end_pos = i
                        break
                    if ch == "\n":
                        so_far = code_no_comments[start:i].rstrip()
                        # R10-21: Continue across newline when the next line starts with a member chain (`.` or `?.`, e.g. `z\n  .object(...)`)
                        pk = i + 1
                        while pk < limit and code_no_comments[pk] in " \t\r\n":
                            pk += 1
                        continues_member = pk < limit and (
                            code_no_comments[pk] == "." or code_no_comments[pk : pk + 2] == "?."
                        )
                        if not continues_member and so_far and so_far[-1] not in ("=", ":", "+", "-", ",", "|", "&", "?", ".", "("):
                            end_pos = i
                            break
            i += 1
        rhs = code_no_comments[start:end_pos].strip()
        if rhs:
            bindings.setdefault(var_name, []).append((ln_no, rhs))
    return bindings


def _lookup_js_binding(bindings: dict[str, list[tuple[int, str]]], name: str, ref_line: int) -> str | None:
    """Return the closest binding RHS for `name` at or before `ref_line` (fallback to earliest in file)."""
    entries = bindings.get(name)
    if not entries:
        return None
    before = [rhs for ln, rhs in entries if ln <= ref_line]
    return before[-1] if before else entries[0][1]


def _extract_js_imported_identifiers(code_no_comments: str) -> set[str]:
    """Collect imported identifier names in a JS/TS file to distinguish cross-module refs from local definitions."""
    imported: set[str] = set()
    for m in re.finditer(r"""\bimport[ \t]+(?!type\b)([^\n;]{1,300}?)[ \t]+from[ \t]+['"][^'"]+['"]""", code_no_comments):
        clause = m.group(1).strip()
        # Named imports `{ a, b as c }`
        for bm in re.finditer(r"\{([^}]+)\}", clause):
            for part in bm.group(1).split(","):
                tok = part.strip()
                if not tok:
                    continue
                if " as " in tok:
                    imported.add(tok.split(" as ", 1)[1].strip())
                else:
                    imported.add(tok.split()[-1].strip())
        # Default / namespace import
        no_braces = re.sub(r"\{[^}]*\}", "", clause)
        for part in no_braces.split(","):
            tok = part.strip()
            if not tok:
                continue
            if " as " in tok:
                imported.add(tok.split(" as ", 1)[1].strip())
            elif re.fullmatch(r"[A-Za-z_$][\w$]*", tok):
                imported.add(tok)
    return imported


def _split_js_top_level_args(call_text: str) -> list[str]:
    """Split top-level arguments inside the first balanced `(...)` of `call_text`."""
    open_idx = call_text.find("(")
    if open_idx == -1:
        return []
    args: list[str] = []
    depth = 0
    in_str: str | None = None
    arg_start = open_idx + 1
    i = open_idx
    n = len(call_text)
    while i < n:
        ch = call_text[i]
        if in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_str:
                in_str = None
        else:
            if ch in ("'", '"', "`"):
                in_str = ch
            elif ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
                if depth == 0:
                    tail = call_text[arg_start:i].strip()
                    if tail:
                        args.append(tail)
                    return args
            elif ch == "," and depth == 1:
                args.append(call_text[arg_start:i].strip())
                arg_start = i + 1
        i += 1
    tail = call_text[arg_start:].strip()
    if tail:
        args.append(tail)
    return args


def _extract_js_object_prop(obj_text: str, prop_name: str) -> str | None:
    """Extract the top-level value of property `prop_name` inside a JS object literal `{ ... }`."""
    s = _strip_js_ts_casts(obj_text)
    if not s.startswith("{"):
        return None
    depth = 0
    in_str: str | None = None
    i = 0
    n = len(s)
    prop_len = len(prop_name)
    while i < n:
        ch = s[i]
        if in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            # R8-24: Support quoted property names at top level (`"hsts": false`, `'hsts': false`)
            if depth == 1 and ch in ("'", '"') and i + 1 + prop_len < n and s[i + 1 : i + 1 + prop_len] == prop_name and s[i + 1 + prop_len] == ch:
                j = i + 2 + prop_len
                while j < n and s[j] in " \t\r\n":
                    j += 1
                if j < n and s[j] == ":":
                    val_start = j + 1
                    k = val_start
                    v_depth = 0
                    v_str: str | None = None
                    while k < n:
                        c2 = s[k]
                        if v_str:
                            if c2 == "\\" and k + 1 < n:
                                k += 2
                                continue
                            if c2 == v_str:
                                v_str = None
                        else:
                            if c2 in ("'", '"', "`"):
                                v_str = c2
                            elif c2 in "{[(":
                                v_depth += 1
                            elif c2 in "}])":
                                if v_depth == 0:
                                    return s[val_start:k].strip()
                                v_depth -= 1
                            elif c2 == "," and v_depth == 0:
                                return s[val_start:k].strip()
                        k += 1
                    return s[val_start:].strip()
            in_str = ch
            i += 1
            continue
        if ch in "{[(":
            depth += 1
            i += 1
            continue
        if ch in "}])":
            depth -= 1
            i += 1
            continue
        if depth == 1 and s[i : i + prop_len] == prop_name:
            prev_ok = i == 0 or not (s[i - 1].isalnum() or s[i - 1] in ("_", "$", "."))
            after_pos = i + prop_len
            next_ok = after_pos >= n or not (s[after_pos].isalnum() or s[after_pos] in ("_", "$"))
            if prev_ok and next_ok:
                j = after_pos
                while j < n and s[j] in " \t\r\n":
                    j += 1
                if j < n and s[j] == ":":
                    # Found `prop_name: <value>`
                    val_start = j + 1
                    k = val_start
                    v_depth = 0
                    v_str: str | None = None
                    while k < n:
                        c2 = s[k]
                        if v_str:
                            if c2 == "\\" and k + 1 < n:
                                k += 2
                                continue
                            if c2 == v_str:
                                v_str = None
                        else:
                            if c2 in ("'", '"', "`"):
                                v_str = c2
                            elif c2 in "{[(":
                                v_depth += 1
                            elif c2 in "}])":
                                if v_depth == 0:
                                    return s[val_start:k].strip()
                                v_depth -= 1
                            elif c2 == "," and v_depth == 0:
                                return s[val_start:k].strip()
                        k += 1
                    return s[val_start:].strip()
                if j < n and s[j] in (",", "}"):
                    # ES6 shorthand `{ annotations }`
                    return prop_name
        i += 1
    return None


_JS_SCHEMA_BUILDER_CALL_RE = re.compile(
    r"^(?:z\s*\.\s*\w+|jsonSchema\w*|fromJsonSchema|toJsonSchema|zodToJsonSchema|Type\s*\.\s*\w+|yup\s*\.\s*\w+|Joi\s*\.\s*\w+)(?:<[^>]*>)?\s*\("
)


def _extract_js_z_object_inner(expr: str) -> str | None:
    """R10-21: If `expr` starts with `z.object({ ... })` (allowing whitespace/newlines and chained `.strict()` etc.), return the `{ ... }` text."""
    s = _strip_js_ts_casts(expr)
    m = re.match(r"^z\s*\.\s*object\s*\(", s)
    if not m:
        return None
    open_p = m.end() - 1
    depth = 0
    in_str: str | None = None
    close_p = -1
    i = open_p
    n = len(s)
    while i < n:
        ch = s[i]
        if in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_str:
                in_str = None
        else:
            if ch in ("'", '"', "`"):
                in_str = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    close_p = i
                    break
        i += 1
    if close_p == -1:
        return None
    return s[open_p + 1 : close_p].strip()


def _lookup_js_binding_with_line(
    bindings: dict[str, list[tuple[int, str]]], name: str, ref_line: int
) -> tuple[int, str] | None:
    """Return `(def_line, rhs)` for the closest binding of `name` at or before `ref_line` (fallback to earliest)."""
    entries = bindings.get(name)
    if not entries:
        return None
    chosen: tuple[int, str] | None = None
    for ln, rhs in entries:
        if ln <= ref_line:
            chosen = (ln, rhs)
        else:
            break
    return chosen if chosen is not None else entries[0]


def _resolve_js_schema_prop(
    val_expr: str | None,
    bindings: dict[str, list[tuple[int, str]]],
    imported_names: set[str],
    ref_line: int,
    *,
    shape_cache: dict[tuple[str, int], tuple[bool, str]] | None = None,
) -> tuple[bool, str]:
    """Evaluate a JS `inputSchema` value with 1-level intra-file identifier & `.shape` resolution -> (has_schema, state) (R6-15, R10-21, R11-12)."""
    if val_expr is None:
        return False, "missing"
    v = _strip_js_ts_casts(val_expr)
    if not v or v in ("null", "undefined"):
        return False, "missing"
    # R10-21 & R11-12: Resolve `<Ident>.shape` with per-binding memoization so large shared schemas are parsed once
    m_shape = re.fullmatch(r"([A-Za-z_$][\w$]*)\s*\.\s*shape", v)
    if m_shape:
        base_name = m_shape.group(1)
        lu_pair = _lookup_js_binding_with_line(bindings, base_name, ref_line)
        if lu_pair is None:
            return False, "unresolved"
        def_ln, base_rhs = lu_pair
        cache_k = (f"shape:{base_name}", def_ln)
        if shape_cache is not None and cache_k in shape_cache:
            return shape_cache[cache_k]
        inner_z = _extract_js_z_object_inner(base_rhs)
        if inner_z is None:
            res = (False, "unresolved")
        else:
            inner_z = _strip_js_ts_casts(inner_z)
            if re.fullmatch(r"[A-Za-z_$][\w$]*", inner_z):
                inner_lu = _lookup_js_binding(bindings, inner_z, ref_line)
                if inner_lu is None:
                    res = (False, "unresolved")
                else:
                    inner_z = _strip_js_ts_casts(inner_lu)
                    if re.fullmatch(r"\{\s*\}", inner_z):
                        res = (False, "missing")
                    elif inner_z.startswith("{") and inner_z.endswith("}"):
                        res = (True, "declared")
                    else:
                        res = (False, "unresolved")
            elif re.fullmatch(r"\{\s*\}", inner_z):
                res = (False, "missing")
            elif inner_z.startswith("{") and inner_z.endswith("}"):
                res = (True, "declared")
            else:
                res = (False, "unresolved")
        if shape_cache is not None:
            shape_cache[cache_k] = res
        return res
    if re.fullmatch(r"[A-Za-z_$][\w$]*", v):
        lu_pair = _lookup_js_binding_with_line(bindings, v, ref_line)
        if lu_pair is None:
            # Unresolved identifier (loop variable, function parameter, or imported symbol) -> halt (R6-15)
            return False, "unresolved"
        def_ln, resolved = lu_pair
        cache_k = (f"id:{v}", def_ln)
        if shape_cache is not None and cache_k in shape_cache:
            return shape_cache[cache_k]
        v_res = _strip_js_ts_casts(resolved)
        if re.fullmatch(r"\{\s*\}", v_res) or re.fullmatch(r"z\s*\.\s*object\(\s*\{\s*\}\s*\)", v_res) or v_res in ("null", "undefined"):
            out = (False, "missing")
        elif (iz := _extract_js_z_object_inner(v_res)) is not None:
            out = (False, "missing") if re.fullmatch(r"\{\s*\}", _strip_js_ts_casts(iz)) else (True, "declared")
        elif v_res.startswith("{") and v_res.endswith("}"):
            out = (True, "declared")
        elif _JS_SCHEMA_BUILDER_CALL_RE.match(v_res):
            out = (True, "declared")
        else:
            out = (False, "unresolved")
        if shape_cache is not None:
            shape_cache[cache_k] = out
        return out
    if re.fullmatch(r"\{\s*\}", v) or re.fullmatch(r"z\s*\.\s*object\(\s*\{\s*\}\s*\)", v) or v in ("null", "undefined"):
        return False, "missing"
    inner_z_direct = _extract_js_z_object_inner(v)
    if inner_z_direct is not None:
        if re.fullmatch(r"\{\s*\}", _strip_js_ts_casts(inner_z_direct)):
            return False, "missing"
        return True, "declared"
    if v.startswith("{") and v.endswith("}"):
        return True, "declared"
    if _JS_SCHEMA_BUILDER_CALL_RE.match(v):
        return True, "declared"
    # Member/index expression (e.g. `t.schema`, `SPECS[n]`) or unknown dynamic call -> unresolved (R6-15)
    return False, "unresolved"


def _extract_js_object_spreads(obj_text: str) -> list[str]:
    """Extract top-level `...expr` spread targets inside a JS object literal `{ ... }`."""
    s = _strip_js_ts_casts(obj_text)
    if not s.startswith("{"):
        return []
    spreads: list[str] = []
    depth = 0
    in_str: str | None = None
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            in_str = ch
            i += 1
            continue
        if ch in "{[(":
            depth += 1
            i += 1
            continue
        if ch in "}])":
            depth -= 1
            i += 1
            continue
        if depth == 1 and s[i : i + 3] == "...":
            val_start = i + 3
            k = val_start
            v_depth = 0
            v_str: str | None = None
            while k < n:
                c2 = s[k]
                if v_str:
                    if c2 == "\\" and k + 1 < n:
                        k += 2
                        continue
                    if c2 == v_str:
                        v_str = None
                else:
                    if c2 in ("'", '"', "`"):
                        v_str = c2
                    elif c2 in "{[(":
                        v_depth += 1
                    elif c2 in "}])":
                        if v_depth == 0:
                            break
                        v_depth -= 1
                    elif c2 == "," and v_depth == 0:
                        break
                k += 1
            target = s[val_start:k].strip()
            if target:
                spreads.append(target)
            i = k
            continue
        i += 1
    return spreads


def _resolve_js_spread_obj(
    spread_expr: str,
    bindings: dict[str, list[tuple[int, str]]],
    ref_line: int,
) -> str | None:
    """Resolve `ident` or `ident.prop` spread target to a JS `{ ... }` object literal if defined locally."""
    expr = _strip_js_ts_casts(spread_expr)
    if re.fullmatch(r"[A-Za-z_$][\w$]*", expr):
        rhs = _lookup_js_binding(bindings, expr, ref_line)
        if rhs:
            rhs = _strip_js_ts_casts(rhs)
            return rhs if rhs.startswith("{") else None
        return None
    m_dot = re.fullmatch(r"([A-Za-z_$][\w$]*)\.([A-Za-z_$][\w$]*)", expr)
    if m_dot:
        base_rhs = _lookup_js_binding(bindings, m_dot.group(1), ref_line)
        if base_rhs:
            prop_val = _extract_js_object_prop(base_rhs, m_dot.group(2))
            if prop_val:
                prop_val = _strip_js_ts_casts(prop_val)
                if re.fullmatch(r"[A-Za-z_$][\w$]*", prop_val):
                    prop_rhs = _lookup_js_binding(bindings, prop_val, ref_line)
                    prop_val = _strip_js_ts_casts(prop_rhs) if prop_rhs else ""
                return prop_val if prop_val.startswith("{") else None
    return None


def _extract_js_prop_with_spreads(
    obj_text: str,
    prop_name: str,
    bindings: dict[str, list[tuple[int, str]]],
    ref_line: int,
) -> tuple[str | None, bool]:
    """Return (prop_value_or_None, had_unresolved_spread) searching direct properties then local spreads."""
    direct = _extract_js_object_prop(obj_text, prop_name)
    if direct is not None:
        return direct, False
    had_unresolved = False
    for sp in _extract_js_object_spreads(obj_text):
        sp_obj = _resolve_js_spread_obj(sp, bindings, ref_line)
        if sp_obj is None:
            had_unresolved = True
            continue
        found = _extract_js_object_prop(sp_obj, prop_name)
        if found is not None:
            return found, False
    return None, had_unresolved


def _resolve_js_annotations_prop(
    val_expr: str | None,
    obj_text: str,
    bindings: dict[str, list[tuple[int, str]]],
    ref_line: int,
    *,
    had_unresolved_parent_spread: bool = False,
) -> tuple[bool | None, bool | None, str]:
    """Evaluate JS `annotations` value with 1-level intra-file & spread resolution -> (ro, destr, state)."""
    target_obj: str | None = None
    if val_expr is not None:
        v = _strip_js_ts_casts(val_expr)
        if not v or v in ("null", "undefined"):
            return None, None, "missing"
        if re.fullmatch(r"[A-Za-z_$][\w$]*", v):
            resolved = _lookup_js_binding(bindings, v, ref_line)
            if resolved is None:
                return None, None, "unresolved"
            v = _strip_js_ts_casts(resolved)
        if v.startswith("{"):
            target_obj = v
        else:
            return None, None, "unresolved"
    else:
        target_obj = obj_text

    ro_val, ro_unres = _extract_js_prop_with_spreads(target_obj, "readOnlyHint", bindings, ref_line)
    destr_val, d_unres = _extract_js_prop_with_spreads(target_obj, "destructiveHint", bindings, ref_line)
    ro_clean = _strip_js_ts_casts(ro_val) if ro_val is not None else None
    destr_clean = _strip_js_ts_casts(destr_val) if destr_val is not None else None
    ro = True if ro_clean == "true" else (False if ro_clean == "false" else None)
    destr = True if destr_clean == "true" else (False if destr_clean == "false" else None)
    # R10-22: Hint key present with a non-literal value (e.g. `readOnlyHint: !W`) -> unresolved (never "declare none")
    ro_nonlit = ro_clean is not None and ro_clean not in ("true", "false", "null", "undefined")
    destr_nonlit = destr_clean is not None and destr_clean not in ("true", "false", "null", "undefined")
    if ro_nonlit or destr_nonlit:
        return None, None, "unresolved"
    if ro is not None or destr is not None:
        return ro, destr, "declared"
    if ro_unres or d_unres or had_unresolved_parent_spread:
        return None, None, "unresolved"
    return None, None, "missing"


def _is_non_none_non_bool_ast(node: ast.AST | None) -> bool:
    if node is None:
        return False
    if isinstance(node, ast.Constant) and (node.value is None or isinstance(node.value, bool)):
        return False
    return True


def _extract_py_tool_annotations(
    ann_node: ast.AST | None,
    ann_vars: dict[str, tuple[bool | None, bool | None, str]],
    ann_helpers: dict[str, ast.Call] | None = None,
) -> tuple[bool | None, bool | None, str]:
    """Extract (readOnlyHint, destructiveHint, state) from a Python annotations AST expression (R5-1, R5-14, R10-22)."""
    if ann_node is None:
        return None, None, "missing"
    if isinstance(ann_node, ast.Constant) and ann_node.value is None:
        return None, None, "missing"
    if isinstance(ann_node, ast.Call):
        has_kw_unpack = any(k.arg is None for k in ann_node.keywords)
        kw = {k.arg: k.value for k in ann_node.keywords if k.arg}
        ro_n = kw.get("readOnlyHint") if "readOnlyHint" in kw else kw.get("read_only_hint")
        destr_n = kw.get("destructiveHint") if "destructiveHint" in kw else kw.get("destructive_hint")
        if _is_non_none_non_bool_ast(ro_n) or _is_non_none_non_bool_ast(destr_n):
            return None, None, "unresolved"
        ro = _literal_bool(ro_n)
        destr = _literal_bool(destr_n)
        if ro is not None or destr is not None:
            return ro, destr, "declared"
        if has_kw_unpack:
            return None, None, "unresolved"
        cname = _get_call_name(ann_node.func)
        if cname in ("ToolAnnotations", "types.ToolAnnotations") or cname.endswith(".ToolAnnotations"):
            return None, None, "missing"
        # R5-14: Same-module helper function returning a single ToolAnnotations(...) with literal/arg hints
        if ann_helpers and cname in ann_helpers:
            helper_call = ann_helpers[cname]
            h_kw = {k.arg: k.value for k in helper_call.keywords if k.arg}
            call_arg_map = {k.arg: _literal_bool(k.value) for k in ann_node.keywords if k.arg}

            def _resolve_h_hint(key1: str, key2: str) -> bool | None:
                val_n = h_kw.get(key1) if key1 in h_kw else h_kw.get(key2)
                if val_n is None:
                    return None
                lit = _literal_bool(val_n)
                if lit is not None:
                    return lit
                if isinstance(val_n, ast.Name) and val_n.id in call_arg_map:
                    return call_arg_map[val_n.id]
                return None

            h_ro = _resolve_h_hint("readOnlyHint", "read_only_hint")
            h_destr = _resolve_h_hint("destructiveHint", "destructive_hint")
            if h_ro is not None or h_destr is not None:
                return h_ro, h_destr, "declared"
        # Dynamic/unresolvable helper call -> unresolved
        return None, None, "unresolved"
    if isinstance(ann_node, ast.Dict):
        has_dict_unpack = any(k is None for k in ann_node.keys)
        kv = {_literal_str(k): v for k, v in zip(ann_node.keys, ann_node.values) if _literal_str(k)}
        ro_n = kv.get("readOnlyHint") if "readOnlyHint" in kv else kv.get("read_only_hint")
        destr_n = kv.get("destructiveHint") if "destructiveHint" in kv else kv.get("destructive_hint")
        if _is_non_none_non_bool_ast(ro_n) or _is_non_none_non_bool_ast(destr_n):
            return None, None, "unresolved"
        ro = _literal_bool(ro_n)
        destr = _literal_bool(destr_n)
        if ro is not None or destr is not None:
            return ro, destr, "declared"
        if has_dict_unpack:
            return None, None, "unresolved"
        return None, None, "missing"
    if isinstance(ann_node, ast.Name):
        if ann_node.id in ann_vars:
            ro, destr, st = ann_vars[ann_node.id]
            return ro, destr, st
        return None, None, "unresolved"
    return None, None, "unresolved"


def _resolve_py_schema_node(
    schema_node: ast.AST | None,
    py_schema_vars: dict[str, str],
    py_func_defs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
) -> tuple[bool, str]:
    """R10-23: Evaluate a Python MCP `inputSchema` AST expression -> (has_schema, state)."""
    if schema_node is None:
        return False, "missing"
    if isinstance(schema_node, ast.Constant) and schema_node.value is None:
        return False, "missing"
    if isinstance(schema_node, ast.Dict):
        if not schema_node.keys:
            return False, "missing"
        if all(k is None for k in schema_node.keys):
            return False, "unresolved"
        return True, "declared"
    if isinstance(schema_node, ast.Name):
        st = py_schema_vars.get(schema_node.id)
        if st == "declared":
            return True, "declared"
        if st == "missing":
            return False, "missing"
        return False, "unresolved"
    if isinstance(schema_node, (ast.Subscript, ast.Attribute)):
        return False, "unresolved"
    if isinstance(schema_node, ast.Call):
        cname = _get_call_name(schema_node.func)
        if cname == "dict":
            if schema_node.args or schema_node.keywords:
                return True, "declared"
            return False, "missing"
        if isinstance(schema_node.func, ast.Attribute) and schema_node.func.attr in (
            "model_json_schema",
            "schema",
            "json_schema",
        ):
            return True, "declared"
        if isinstance(schema_node.func, ast.Name) and schema_node.func.id in py_func_defs:
            fn_def = py_func_defs[schema_node.func.id]
            ret_nodes = [
                n for n in ast.walk(fn_def)
                if isinstance(n, ast.Return) and n.value is not None
            ]
            if ret_nodes and all(
                isinstance(rn.value, ast.Dict)
                and len(rn.value.keys) > 0
                and any(k is not None for k in rn.value.keys)
                for rn in ret_nodes
            ):
                return True, "declared"
            if ret_nodes and all(
                isinstance(rn.value, ast.Dict) and len(rn.value.keys) == 0
                for rn in ret_nodes
            ):
                return False, "missing"
        return False, "unresolved"
    return False, "unresolved"


def _infer_py_decorated_tool_schema(fn_node: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[bool, str, bool]:
    """Infer inputSchema declaration from a decorated Python MCP tool function's parameter annotations (R5-1).

    Returns (has_schema, schema_state, no_params).
    """
    args = fn_node.args
    if args.vararg is not None or args.kwarg is not None:
        return False, "missing", False
    all_params = list(args.posonlyargs) + list(args.args) + list(args.kwonlyargs)
    checked_params: list[ast.arg] = []
    for idx, p in enumerate(all_params):
        if idx == 0 and p.arg in ("self", "cls"):
            continue
        if p.arg.lower() in ("ctx", "context"):
            continue
        if p.annotation is not None:
            try:
                ann_str = ast.unparse(p.annotation)
            except Exception:
                ann_str = ""
            if "Context" in ann_str:
                continue
        checked_params.append(p)
    if not checked_params:
        return True, "declared", True
    if all(p.annotation is not None for p in checked_params):
        return True, "declared", False
    return False, "missing", False


def _is_valid_hsts_max_age(val: str) -> bool:
    """Return True if HSTS header string contains `max-age=<int >= 15552000>` (180 days; R5-13)."""
    m = _HSTS_MAX_AGE_RE.search(val)
    if not m:
        return False
    try:
        return int(m.group(1)) >= 15_552_000
    except ValueError:
        return False


_UNRESOLVED = object()
_HSTS_MAX_AGE_RE = re.compile(r"(?i)\bmax-age\s*=\s*([1-9]\d*)\b")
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
_RBAC_EXACT_NAMES: frozenset[str] = frozenset(
    {
        "require_role",
        "require_roles",
        "require_permission",
        "require_permissions",
        "check_role",
        "check_permission",
        "role_required",
        "roles_required",
        "permission_required",
        "permissions_required",
        "permissionrequiredmixin",
        "role_checker",
        "rolechecker",
        "enforce_rbac",
        "rbac_required",
    }
)
_RBAC_ALLOWED_PREFIXES: tuple[str, ...] = (
    "require_role_",
    "require_permission_",
    "enforce_rbac_",
)
_RBAC_NEGATION_PREFIXES: tuple[str, ...] = (
    "disable_",
    "skip_",
    "bypass_",
    "no_",
    "without_",
    "ignore_",
)


def _is_rbac_guard_name(short_name: str) -> bool:
    """Exact/prefix RBAC guard matcher (R5-18, R6-20: rejects unrelated helpers like `check_role_exists`)."""
    low = short_name.lower()
    if low.startswith(_RBAC_NEGATION_PREFIXES):
        return False
    return low in _RBAC_EXACT_NAMES or low.startswith(_RBAC_ALLOWED_PREFIXES)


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
    "accesscontrol",
)


def _is_authz_lib_symbol(resolved_name: str) -> bool:
    """Dot-boundary match against known external authorization libraries (R6-20)."""
    low = resolved_name.lower()
    return any(low == p or low.startswith(p + ".") for p in _AUTHZ_LIB_PREFIXES)


_CLIENT_EXPOSED_ENV_PREFIXES: tuple[str, ...] = (
    "VITE_",
    "NEXT_PUBLIC_",
    "REACT_APP_",
    "PUBLIC_",
    "EXPO_PUBLIC_",
    "NUXT_PUBLIC_",
    "GATSBY_",
)


def _is_client_exposed_env_var_name(name: str) -> bool:
    """R9-16: True for frontend build-time variables inlined into browser bundles."""
    up = name.strip().upper()
    return any(up.startswith(p) for p in _CLIENT_EXPOSED_ENV_PREFIXES)


_SEMVER_EXEMPT_MANIFEST_NAMES: frozenset[str] = frozenset(
    {
        "package.json",
        "package-lock.json",
        "npm-shrinkwrap.json",
        "bun.lock",
        "yarn.lock",
        "pnpm-lock.yaml",
        "pnpm-workspace.yaml",
        "pyproject.toml",
        "pipfile",
        "cargo.toml",
        "composer.json",
        "deno.json",
        "deno.jsonc",
        "pubspec.yaml",
    }
)


def _is_fallback_placeholder(value: str) -> bool:
    stripped = value.strip()
    if not stripped:
        return True
    low = stripped.lower()
    if low in ("true", "false"):
        return True
    if re.fullmatch(r"-?\d+(?:\.\d+)?", stripped):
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
    if isinstance(node, ast.Subscript):
        base = _eval_py_const(node.value, const_map)
        idx = _eval_py_const(node.slice, const_map)
        if base is not _UNRESOLVED and idx is not _UNRESOLVED:
            if isinstance(base, dict) and idx in base:
                return base[idx]
            if isinstance(base, (list, tuple)) and isinstance(idx, int) and -len(base) <= idx < len(base):
                return base[idx]
        return _UNRESOLVED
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


_JS_REGEX_PRECEDING_CHARS = frozenset("(,=:![&|?{};+-*%<>~^")
_JS_REGEX_PRECEDING_WORDS = frozenset({"return", "typeof", "case", "in", "of", "void", "delete", "throw", "new"})


def _mask_js_comments_and_strings(content: str, *, mask_strings: bool = True) -> str:
    """Linear-time JS/TS comment, regex literal, and optional string/template masker preserving exact offsets & newlines (R8-22, R9-20, R9-21).

    Tracks nested template-literal `${ ... }` brace depth with a stack so nested templates never desynchronize
    and regex-literal detection never runs inside template string parts. Remembers EOF-unclosed `/*` and `` ` ``
    so repeated openers stay strictly O(N).
    """
    out: list[str] = []
    i = 0
    n = len(content)
    last_sig_ch = ""
    last_sig_word = ""
    at_line_start = True
    in_tpl_text = False
    tpl_brace_stack: list[int] = []
    no_more_block_comment_close = False
    no_more_backtick = False
    next_unescaped_bt = -1

    while i < n:
        ch = content[i]
        nxt = content[i + 1] if i + 1 < n else ""

        # R9-20: Inside template literal text part (never run comment or regex-literal detection here)
        if in_tpl_text:
            if ch == "\\" and i + 1 < n:
                if mask_strings:
                    out.append(" ")
                    out.append("\n" if nxt == "\n" else " ")
                else:
                    out.append(ch)
                    out.append(nxt)
                i += 2
                continue
            if ch == "$" and nxt == "{":
                out.append("  " if mask_strings else "${")
                tpl_brace_stack.append(0)
                in_tpl_text = False
                last_sig_ch = "{"
                last_sig_word = ""
                at_line_start = False
                i += 2
                continue
            if ch == "`":
                out.append(" " if mask_strings else "`")
                in_tpl_text = False
                last_sig_ch = ")"
                last_sig_word = ""
                at_line_start = False
                i += 1
                continue
            out.append("\n" if ch == "\n" else (" " if mask_strings else ch))
            i += 1
            continue

        # Line comment //
        if ch == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n and content[i] != "\n":
                out.append(" ")
                i += 1
            continue
        # Block comment /* ... */ (R8-22 & R9-21: if unclosed to EOF, remember and never rescan)
        if ch == "/" and nxt == "*":
            close_pos = -1 if no_more_block_comment_close else content.find("*/", i + 2)
            if close_pos != -1:
                out.append("  ")
                i += 2
                while i < close_pos:
                    out.append("\n" if content[i] == "\n" else " ")
                    i += 1
                out.append("  ")
                i = close_pos + 2
                continue
            no_more_block_comment_close = True
            out.append(ch)
            last_sig_ch = ch
            last_sig_word = ""
            at_line_start = False
            i += 1
            continue
        # Regex literal /.../ (R8-22: recognize when preceded by operator/punct/keyword/line-start, single-line only)
        if ch == "/" and (
            at_line_start
            or last_sig_ch == ""
            or last_sig_ch in _JS_REGEX_PRECEDING_CHARS
            or last_sig_word in _JS_REGEX_PRECEDING_WORDS
        ):
            j = i + 1
            in_cls = False
            found_end = -1
            while j < n:
                rc = content[j]
                if rc in ("\n", "\r"):
                    break
                if rc == "\\" and j + 1 < n and content[j + 1] not in ("\n", "\r"):
                    j += 2
                    continue
                if rc == "[":
                    in_cls = True
                elif rc == "]" and in_cls:
                    in_cls = False
                elif rc == "/" and not in_cls:
                    found_end = j
                    break
                j += 1
            if found_end != -1:
                if mask_strings:
                    out.append(" " * (found_end - i + 1))
                else:
                    out.append("/")
                    if found_end > i + 1:
                        out.append(" " * (found_end - i - 1))
                    out.append("/")
                i = found_end + 1
                last_sig_ch = ")"
                last_sig_word = ""
                at_line_start = False
                continue
        # Template literal start (R8-22, R9-20, R9-21)
        if ch == "`":
            if not no_more_backtick and next_unescaped_bt <= i:
                j_t = i + 1
                found_bt = -1
                while j_t < n:
                    ct = content[j_t]
                    if ct == "\\" and j_t + 1 < n:
                        j_t += 2
                        continue
                    if ct == "`":
                        found_bt = j_t
                        break
                    j_t += 1
                if found_bt == -1:
                    no_more_backtick = True
                else:
                    next_unescaped_bt = found_bt
            if no_more_backtick:
                out.append(" " if mask_strings else ch)
                last_sig_ch = ch
                last_sig_word = ""
                at_line_start = False
                i += 1
                continue
            out.append(" " if mask_strings else ch)
            in_tpl_text = True
            i += 1
            continue
        # Single / double quoted strings
        if ch in ('"', "'"):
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
                if c == "\n":
                    out.append("\n")
                    i += 1
                    break
                out.append(" " if mask_strings else c)
                i += 1
            last_sig_ch = ")"
            last_sig_word = ""
            at_line_start = False
            continue
        # Brace tracking inside `${ ... }` template interpolation
        if tpl_brace_stack:
            if ch == "{":
                tpl_brace_stack[-1] += 1
                out.append(ch)
                last_sig_ch = "{"
                last_sig_word = ""
                at_line_start = False
                i += 1
                continue
            if ch == "}":
                if tpl_brace_stack[-1] == 0:
                    tpl_brace_stack.pop()
                    out.append(" " if mask_strings else "}")
                    in_tpl_text = True
                    i += 1
                    continue
                tpl_brace_stack[-1] -= 1
                out.append(ch)
                last_sig_ch = "}"
                last_sig_word = ""
                at_line_start = False
                i += 1
                continue
        out.append(ch)
        if ch == "\n":
            at_line_start = True
            last_sig_word = ""
        elif ch in (" ", "\t", "\r"):
            pass
        elif ch.isalnum() or ch in ("_", "$"):
            if i > 0 and (content[i - 1].isalnum() or content[i - 1] in ("_", "$")):
                last_sig_word += ch
            else:
                last_sig_word = ch
            last_sig_ch = ch
            at_line_start = False
        else:
            last_sig_ch = ch
            last_sig_word = ""
            at_line_start = False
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
        "google.genai",
        "langchain_openai",
        "langchain_anthropic",
        "langchain_groq",
        "langchain_mistralai",
        "langchain_cohere",
        "langchain_google_genai",
        "langchain_fireworks",
        "langchain_together",
        "langchain_huggingface",
        "langchain_xai",
        "langchain_ollama",
        "langchain_deepseek",
        "langchain_nvidia_ai_endpoints",
        "langchain_perplexity",
        "langchain.chat_models",
        "ollama",
        "cerebras.cloud.sdk",
        "together",
        "fireworks",
        "pydantic_ai",
        "xai_sdk",
        "deepseek",
        "perplexity",
        "replicate",
        "huggingface_hub",
    }
)
_ENTERPRISE_PY_LANGCHAIN_MODULES: frozenset[str] = frozenset(
    {
        "langchain_aws",
        "langchain_google_vertexai",
        "langchain_core",
        "langchain_text_splitters",
    }
)
_COMMERCIAL_JS_LLM_PACKAGES: frozenset[str] = frozenset(
    {
        "openai",
        "@anthropic-ai/sdk",
        "ollama",
        "@cerebras/cerebras_cloud_sdk",
        "@perplexity-ai/perplexity_ai",
        "fireworks-ai",
        "@google/generative-ai",
        "@google/genai",
        "groq-sdk",
        "cohere-ai",
        "@mistralai/mistralai",
        "together-ai",
        "replicate",
    }
)
_ENTERPRISE_JS_LLM_PACKAGES: dict[str, tuple[str, str, str]] = {
    "@ai-sdk/azure": ("azure_openai", "azure_openai", "Azure OpenAI (Vercel AI SDK)"),
    "@ai-sdk/amazon-bedrock": ("aws_bedrock", "aws_bedrock", "AWS Bedrock (Vercel AI SDK)"),
    "@ai-sdk/google-vertex": ("google_vertex_ai", "google_vertex_ai", "Google Vertex AI (Vercel AI SDK)"),
    "@langchain/aws": ("aws_bedrock", "aws_bedrock", "AWS Bedrock (LangChain JS)"),
    "@langchain/google-vertexai": ("google_vertex_ai", "google_vertex_ai", "Google Vertex AI (LangChain JS)"),
    "@anthropic-ai/bedrock-sdk": ("aws_bedrock", "aws_bedrock", "Anthropic on AWS Bedrock"),
    "@anthropic-ai/vertex-sdk": ("google_vertex_ai", "google_vertex_ai", "Anthropic on Google Vertex AI"),
}
_NON_LLM_JS_LANGCHAIN_PACKAGES: frozenset[str] = frozenset(
    {
        "ai",
        "@ai-sdk/react",
        "@ai-sdk/ui-utils",
        "@ai-sdk/provider",
        "@ai-sdk/provider-utils",
        "@ai-sdk/rsc",
        "@langchain/core",
        "@langchain/textsplitters",
    }
)


def _is_commercial_py_llm_module(mod_name: str, top_mod: str) -> bool:
    """R6-24 & R7-6: Prefix-aware commercial Python LLM SDK detector excluding cloud-enterprise and provider-neutral modules."""
    if top_mod in _ENTERPRISE_PY_LANGCHAIN_MODULES:
        return False
    if top_mod == "langchain_community":
        return mod_name in (
            "langchain_community.chat_models",
            "langchain_community.llms",
            "langchain_community.embeddings",
        ) or mod_name.startswith(
            (
                "langchain_community.chat_models.",
                "langchain_community.llms.",
                "langchain_community.embeddings.",
            )
        )
    if mod_name in _COMMERCIAL_PY_LLM_MODULES or top_mod in _COMMERCIAL_PY_LLM_MODULES:
        return True
    if top_mod.startswith("langchain_"):
        return True
    if mod_name.startswith(("langchain.chat_models.", "cerebras.cloud.sdk.")):
        return True
    return False


def _is_commercial_js_llm_package(pkg_base: str, full_pkg: str = "") -> bool:
    """R6-24 & R7-6: Prefix-aware commercial JS/TS LLM SDK detector excluding cloud-enterprise and provider-neutral packages."""
    if pkg_base in _ENTERPRISE_JS_LLM_PACKAGES or pkg_base in _NON_LLM_JS_LANGCHAIN_PACKAGES:
        return False
    if pkg_base == "@langchain/community":
        return bool(re.match(r"^@langchain/community/(?:chat_models|llms|embeddings)(?:/|$)", full_pkg))
    if pkg_base in _COMMERCIAL_JS_LLM_PACKAGES:
        return True
    if pkg_base.startswith("@ai-sdk/") or pkg_base.startswith("@langchain/"):
        return True
    return False


_LLM_NON_CLIENT_SYMBOL_SUFFIXES: tuple[str, ...] = (
    "Error",
    "Warning",
    "Timeout",
    "Options",
    "Config",
    "Param",
    "Params",
    "Completion",
    "Message",
    "Chunk",
    "Response",
    "Request",
    "Event",
    "Delta",
    "Usage",
    "Type",
    "Types",
)


def _is_llm_non_client_symbol(sym: str) -> bool:
    """Return True if `sym` is an SDK exception/type/helper rather than a direct commercial client class (R6-23)."""
    if sym in ("NOT_GIVEN", "Omit", "Stream", "AsyncStream", "BaseModel", "DefaultHttpxClient", "DefaultAsyncHttpxClient"):
        return True
    return sym.endswith(_LLM_NON_CLIENT_SYMBOL_SUFFIXES)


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


def _is_seq_type_annotation(ann: ast.AST | None) -> bool:
    """Return True if a Python type annotation denotes a sequence/list/tuple of command args (R5-3)."""
    if ann is None:
        return False
    try:
        txt = ast.unparse(ann).strip()
    except Exception:
        return False
    base = txt.split("[", 1)[0].strip().rsplit(".", 1)[-1]
    return base in ("list", "List", "Sequence", "MutableSequence", "tuple", "Tuple")


def _collect_scope_seq_vars(
    scope_node: ast.AST,
) -> tuple[dict[str, ast.List | ast.Tuple], set[str]]:
    """Collect single-assigned list/tuple literal variables and Sequence/list-typed variables in a Python scope (R5-3)."""
    assign_counts: dict[str, int] = {}
    list_rhs: dict[str, ast.List | ast.Tuple] = {}
    typed_seqs: set[str] = set()
    non_list_assigned: set[str] = set()

    if isinstance(scope_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        all_args = (
            list(scope_node.args.posonlyargs)
            + list(scope_node.args.args)
            + list(scope_node.args.kwonlyargs)
        )
        for arg in all_args:
            if _is_seq_type_annotation(arg.annotation):
                typed_seqs.add(arg.arg)

    # Walk statements inside this scope without descending into nested functions/classes
    stack: list[ast.AST] = list(getattr(scope_node, "body", []))
    while stack:
        cur = stack.pop()
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(cur, ast.Assign):
            for tgt in cur.targets:
                if isinstance(tgt, ast.Name):
                    assign_counts[tgt.id] = assign_counts.get(tgt.id, 0) + 1
                    if isinstance(cur.value, (ast.List, ast.Tuple)):
                        list_rhs[tgt.id] = cur.value
                    else:
                        non_list_assigned.add(tgt.id)
        elif isinstance(cur, ast.AnnAssign) and isinstance(cur.target, ast.Name):
            name = cur.target.id
            if _is_seq_type_annotation(cur.annotation):
                typed_seqs.add(name)
            if cur.value is not None:
                assign_counts[name] = assign_counts.get(name, 0) + 1
                if isinstance(cur.value, (ast.List, ast.Tuple)):
                    list_rhs[name] = cur.value
                else:
                    non_list_assigned.add(name)
        elif isinstance(cur, ast.AugAssign) and isinstance(cur.target, ast.Name):
            assign_counts[cur.target.id] = assign_counts.get(cur.target.id, 0) + 2
            non_list_assigned.add(cur.target.id)
        for child in ast.iter_child_nodes(cur):
            stack.append(child)

    single_list_vars = {
        k: v
        for k, v in list_rhs.items()
        if assign_counts.get(k, 0) == 1 and k not in non_list_assigned
    }
    typed_seqs -= non_list_assigned
    return single_list_vars, typed_seqs


def _analyze_python_file(
    rel_path: str,
    content: str,
    lines: list[str],
    file_sha256: str,
    collector: _FactCollector | _RiskOnlyCollector,
    *,
    imported_sdks: dict[str, tuple[tuple[str, ...], str, int, str, list[str]]] | None = None,
    prod_py_defs: dict[str, bool] | None = None,
    prod_py_tool_consts: set[tuple[str, str]] | None = None,
    prod_py_tool_lists: set[tuple[str, str]] | None = None,
    env_secret_locations: list[tuple[str, int, str, str, list[str]]] | None = None,
    client_exposed_env_locations: list[tuple[str, int, str, str, list[str]]] | None = None,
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
            prod_py_tool_consts=prod_py_tool_consts,
            prod_py_tool_lists=prod_py_tool_lists,
            env_secret_locations=env_secret_locations,
            client_exposed_env_locations=client_exposed_env_locations,
        )
    except (SyntaxError, RecursionError, ValueError):
        return {
            "dangerous_exec": 0,
            "env_secret_reads": 0,
            "client_exposed_env_reads": 0,
            "parse_failed": 1,
            "exec_incomplete": 0,
        }


def _analyze_python_file_impl(
    rel_path: str,
    content: str,
    lines: list[str],
    file_sha256: str,
    collector: _FactCollector | _RiskOnlyCollector,
    *,
    imported_sdks: dict[str, tuple[tuple[str, ...], str, int, str, list[str]]] | None = None,
    prod_py_defs: dict[str, bool] | None = None,
    prod_py_tool_consts: set[tuple[str, str]] | None = None,
    prod_py_tool_lists: set[tuple[str, str]] | None = None,
    env_secret_locations: list[tuple[str, int, str, str, list[str]]] | None = None,
    client_exposed_env_locations: list[tuple[str, int, str, str, list[str]]] | None = None,
) -> dict[str, int]:
    """Deterministic Python AST analyzer for LLM SDKs, MCP tools, dangerous exec, and auth."""
    counters = {
        "dangerous_exec": 0,
        "env_secret_reads": 0,
        "client_exposed_env_reads": 0,
        "parse_failed": 0,
        "exec_incomplete": 0,
    }
    try:
        tree = ast.parse(content, filename=rel_path)
    except (SyntaxError, RecursionError, ValueError, MemoryError):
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

    bare_imported_openai_lines: list[int] = []
    google_genai_import_lines: list[int] = []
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
                # A-2, R4-3, R5-20: Defer bare `import openai` to inspect whether only AzureOpenAI is accessed
                if alias.name == "openai":
                    bare_imported_openai_lines.append(ln_no)
                elif alias.name == "google.genai" or alias.name.startswith("google.genai."):
                    google_genai_import_lines.append(ln_no)
                elif _is_commercial_py_llm_module(alias.name, top_mod):
                    if alias.name == "google.generativeai" or alias.name.startswith("google.generativeai."):
                        comm_pkg = "google.generativeai"
                    elif alias.name == "langchain.chat_models" or alias.name.startswith("langchain.chat_models."):
                        comm_pkg = "langchain.chat_models"
                    elif alias.name == "cerebras.cloud.sdk" or alias.name.startswith("cerebras.cloud.sdk."):
                        comm_pkg = "cerebras.cloud.sdk"
                    else:
                        comm_pkg = top_mod
                    comm_llm_imports.setdefault(comm_pkg, []).append(ln_no)
        elif isinstance(node, ast.ImportFrom) and node.module:
            # R5-23: Relative imports (`from .openai import Facade`) refer to local modules, never external SDKs
            if getattr(node, "level", 0) and node.level > 0:
                continue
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
            # A-2, R4-3, R5-16, R5-20: Commercial LLM SDK import exceptions for enterprise-only classes
            if node.module == "google.genai" or node.module.startswith("google.genai."):
                google_genai_import_lines.append(ln_no)
            elif node.module == "google" and "genai" in imported_names_from_mod:
                google_genai_import_lines.append(ln_no)
            else:
                # R6-23: Type-only submodules (`openai.types.*`, `anthropic.types.*`) are not direct commercial clients
                is_type_submod = (
                    node.module in ("openai.types", "anthropic.types")
                    or node.module.startswith(("openai.types.", "anthropic.types."))
                )
                is_comm_mod = (not is_type_submod) and (
                    _is_commercial_py_llm_module(node.module, top_mod)
                    or (
                        node.module == "langchain_community"
                        and bool(imported_names_from_mod & {"chat_models", "llms", "embeddings"})
                    )
                )
                if is_comm_mod:
                    non_helper_names = {nm for nm in imported_names_from_mod if not _is_llm_non_client_symbol(nm)}
                    azure_only_openai = node.module == "openai" and non_helper_names <= {
                        "AzureOpenAI",
                        "AsyncAzureOpenAI",
                    }
                    azure_only_lc = node.module == "langchain_openai" and non_helper_names <= {
                        "AzureChatOpenAI",
                        "AzureOpenAIEmbeddings",
                    }
                    enterprise_only_anthropic = node.module == "anthropic" and non_helper_names <= {
                        "AnthropicBedrock",
                        "AsyncAnthropicBedrock",
                        "AnthropicVertex",
                        "AsyncAnthropicVertex",
                    }
                    if not azure_only_openai and not azure_only_lc and not enterprise_only_anthropic:
                        if node.module == "google.generativeai" or node.module.startswith("google.generativeai."):
                            comm_pkg = "google.generativeai"
                        elif node.module == "langchain.chat_models" or node.module.startswith("langchain.chat_models."):
                            comm_pkg = "langchain.chat_models"
                        elif node.module == "cerebras.cloud.sdk" or node.module.startswith("cerebras.cloud.sdk."):
                            comm_pkg = "cerebras.cloud.sdk"
                        else:
                            comm_pkg = top_mod
                        comm_llm_imports.setdefault(comm_pkg, []).append(ln_no)

    # R5-20 & R6-23: Resolve bare `import openai` — skip commercial tag if ONLY `AzureOpenAI`/`AsyncAzureOpenAI` or exceptions/types are accessed
    if bare_imported_openai_lines:
        openai_aliases = {"openai"} | {k for k, v in alias_map.items() if v == "openai"}
        openai_attrs_used: set[str] = set()
        for rn in reachable_nodes:
            if isinstance(rn, ast.Attribute) and isinstance(rn.value, ast.Name) and rn.value.id in openai_aliases:
                openai_attrs_used.add(rn.attr)
        non_helper_attrs = {a for a in openai_attrs_used if not _is_llm_non_client_symbol(a) and a != "types"}
        if not (openai_attrs_used and non_helper_attrs <= {"AzureOpenAI", "AsyncAzureOpenAI"}):
            comm_llm_imports.setdefault("openai", []).extend(bare_imported_openai_lines)

    # R5-16 & R5-20: `google.genai` is direct commercial UNLESS every `Client(...)` call sets `vertexai=True`
    if google_genai_import_lines:
        genai_calls = [
            rn
            for rn in reachable_nodes
            if isinstance(rn, ast.Call) and _resolve_alias(_get_call_name(rn.func), alias_map) in ("google.genai.Client", "genai.Client")
        ]
        all_vertex = bool(genai_calls) and all(
            any(kw.arg == "vertexai" and _literal_bool(kw.value) is True for kw in c.keywords)
            for c in genai_calls
        )
        if not all_vertex:
            comm_llm_imports.setdefault("google.genai", []).extend(google_genai_import_lines)

    # R8-33: Suppress import-level commercial flag for `openai` when all `OpenAI`/`AsyncOpenAI` calls pass a literal `https://<name>.openai.azure.com/...` base_url
    _azure_openai_base_url_re = re.compile(r"^https://[A-Za-z0-9-]+\.openai\.azure\.com(?:/|$)", re.IGNORECASE)
    _enterprise_init_chat_model_providers: dict[str, tuple[str, str, str]] = {
        "bedrock": ("aws_bedrock", "aws_bedrock", "AWS Bedrock"),
        "bedrock_converse": ("aws_bedrock", "aws_bedrock", "AWS Bedrock Converse"),
        "azure_openai": ("azure_openai", "azure_openai", "Azure OpenAI"),
        "google_vertexai": ("google_vertex_ai", "google_vertex_ai", "Google Vertex AI"),
    }
    if "openai" in comm_llm_imports:
        oai_client_calls = [
            rn
            for rn in reachable_nodes
            if isinstance(rn, ast.Call)
            and (
                _get_call_name(rn.func) in ("OpenAI", "AsyncOpenAI", "openai.OpenAI", "openai.AsyncOpenAI")
                or _resolve_alias(_get_call_name(rn.func), alias_map) in ("openai.OpenAI", "openai.AsyncOpenAI")
            )
        ]
        if oai_client_calls and all(
            any(
                kw.arg == "base_url"
                and isinstance(_literal_str(kw.value), str)
                and bool(_azure_openai_base_url_re.match(_literal_str(kw.value).strip()))
                for kw in c.keywords
            )
            for c in oai_client_calls
        ):
            comm_llm_imports.pop("openai", None)

    # R8-33: Suppress import-level commercial flag for `langchain.chat_models` when only `init_chat_model` is imported and every call uses an enterprise literal `model_provider`
    if "langchain.chat_models" in comm_llm_imports:
        lc_cm_imported: set[str] = set()
        for rn in reachable_nodes:
            if isinstance(rn, ast.ImportFrom) and rn.module and (rn.module == "langchain.chat_models" or rn.module.startswith("langchain.chat_models.")):
                for a in rn.names:
                    lc_cm_imported.add(a.name)
        icm_calls = [
            rn
            for rn in reachable_nodes
            if isinstance(rn, ast.Call) and _get_call_name(rn.func).split(".")[-1] == "init_chat_model"
        ]
        if (
            lc_cm_imported
            and lc_cm_imported <= {"init_chat_model"}
            and icm_calls
            and all(
                any(
                    kw.arg == "model_provider"
                    and isinstance((_mp_lit := _literal_str(kw.value)), str)
                    and _mp_lit.strip().lower() in _enterprise_init_chat_model_providers
                    for kw in c.keywords
                )
                for c in icm_calls
            )
        ):
            comm_llm_imports.pop("langchain.chat_models", None)

    for comm_pkg, imp_lines in comm_llm_imports.items():
        unique_lines = sorted(set(imp_lines))
        first_ln = unique_lines[0]
        line_cnt = len(unique_lines)
        cnt_note = f" ({line_cnt} import lines)" if line_cnt > 1 else ""
        collector.add(
            domain="llm_ai_sdk",
            prefix="LLM",
            control_tags=["llm_sdk_detected", "llm_direct_commercial_client"],
            summary=f"LLM SDK or LangChain-family package `{comm_pkg}` imported in production code{cnt_note}.",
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
                elif dyn_call in ("boto3.Session", "boto3.session.Session"):
                    resolved_rhs = "boto3"
                elif dyn_call in ("environ.Env", "Env"):
                    resolved_rhs = "django_environ_env"
                elif dyn_call in ("PyJWT", "jwt.PyJWT", "jwt.api_jwt.PyJWT"):
                    resolved_rhs = "PyJWT"
            if resolved_rhs:
                for tname in target_names:
                    if tname != resolved_rhs:
                        alias_map[tname] = resolved_rhs

    # R5-14: Collect single-return `ToolAnnotations(...)` helper functions in the same module (e.g. `writes(...)`)
    py_tool_ann_helpers: dict[str, ast.Call] = {}
    for stmt in getattr(tree, "body", []):
        if isinstance(stmt, ast.FunctionDef):
            body_stmts = [
                s
                for s in stmt.body
                if not (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant) and isinstance(s.value.value, str))
            ]
            if len(body_stmts) == 1 and isinstance(body_stmts[0], ast.Return) and isinstance(body_stmts[0].value, ast.Call):
                ret_call = body_stmts[0].value
                rc_name = _get_call_name(ret_call.func)
                if rc_name in ("ToolAnnotations", "types.ToolAnnotations") or _resolve_alias(rc_name, alias_map).endswith(".ToolAnnotations"):
                    py_tool_ann_helpers[stmt.name] = ret_call

    # R6-18: Detect mutated dict variables (e.g. `OPTS.update(...)` or `OPTS['verify_signature'] = False`)
    mutated_const_names: set[str] = set()
    mutated_insecure_jwt_dicts: set[str] = set()
    for rn in reachable_nodes:
        if isinstance(rn, ast.Assign):
            for tgt in rn.targets:
                if isinstance(tgt, ast.Subscript) and isinstance(tgt.value, ast.Name):
                    mutated_const_names.add(tgt.value.id)
                    sub_k = _literal_str(tgt.slice)
                    if sub_k == "verify_signature" and _literal_bool(rn.value) is False:
                        mutated_insecure_jwt_dicts.add(tgt.value.id)
        elif isinstance(rn, ast.Call) and isinstance(rn.func, ast.Attribute) and isinstance(rn.func.value, ast.Name):
            if rn.func.attr in ("update", "setdefault", "pop", "clear"):
                mutated_const_names.add(rn.func.value.id)
                if rn.func.attr == "update":
                    for a_upd in rn.args:
                        if isinstance(a_upd, ast.Dict):
                            for dk, dv in zip(a_upd.keys, a_upd.values):
                                if _literal_str(dk) == "verify_signature" and _literal_bool(dv) is False:
                                    mutated_insecure_jwt_dicts.add(rn.func.value.id)
                    for kw_upd in rn.keywords:
                        if kw_upd.arg == "verify_signature" and _literal_bool(kw_upd.value) is False:
                            mutated_insecure_jwt_dicts.add(rn.func.value.id)

    # Populate module-level constant map (2 passes) for JWT options/algorithms, HSTS values, and verify=False (S-2 / S-3 / R6-18 / R7-25)
    const_map: dict[str, Any] = {}
    const_def_lines: dict[str, int] = {}
    for _ in range(2):
        for stmt in tree.body:
            if isinstance(stmt, ast.Assign):
                val = _eval_py_const(stmt.value, const_map)
                if val is not _UNRESOLVED:
                    for t in stmt.targets:
                        if isinstance(t, ast.Name) and t.id not in mutated_const_names:
                            const_map[t.id] = val
                            const_def_lines[t.id] = getattr(stmt, "lineno", 1)
            elif isinstance(stmt, ast.AnnAssign) and stmt.value is not None and isinstance(stmt.target, ast.Name):
                val = _eval_py_const(stmt.value, const_map)
                if val is not _UNRESOLVED and stmt.target.id not in mutated_const_names:
                    const_map[stmt.target.id] = val
                    const_def_lines[stmt.target.id] = getattr(stmt, "lineno", 1)

    # Record production function/class definitions & non-trivial body status for cross-file RBAC resolution (S-3)
    if prod_py_defs is not None:
        for n in ast.walk(tree):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                non_triv = not _is_trivial_py_body(n.body)
                if non_triv or n.name not in prod_py_defs:
                    prod_py_defs[n.name] = non_triv

    # Pre-collect module-level ToolAnnotations / MCP schema constants and tool decorator call IDs (R5-1, R10-22, R10-23)
    py_func_defs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    for rn in reachable_nodes:
        if isinstance(rn, (ast.FunctionDef, ast.AsyncFunctionDef)) and rn.name not in py_func_defs:
            py_func_defs[rn.name] = rn

    py_tool_ann_vars: dict[str, tuple[bool | None, bool | None, str]] = {}
    py_schema_vars: dict[str, str] = {}
    for stmt in getattr(tree, "body", []):
        if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value is not None:
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            t_names = [t.id for t in targets if isinstance(t, ast.Name)]
            if not t_names:
                continue
            if isinstance(stmt.value, ast.Call):
                cname = _get_call_name(stmt.value.func)
                rcname = _resolve_alias(cname, alias_map)
                if cname in ("ToolAnnotations", "types.ToolAnnotations") or rcname.endswith(".ToolAnnotations"):
                    ro_v, destr_v, st_v = _extract_py_tool_annotations(stmt.value, {})
                    for tn in t_names:
                        py_tool_ann_vars[tn] = (ro_v, destr_v, st_v)
                else:
                    _, sch_st = _resolve_py_schema_node(stmt.value, py_schema_vars, py_func_defs)
                    if sch_st == "declared":
                        for tn in t_names:
                            py_schema_vars[tn] = sch_st
            elif isinstance(stmt.value, ast.Dict):
                ro_v, destr_v, st_v = _extract_py_tool_annotations(stmt.value, {})
                if st_v in ("declared", "unresolved"):
                    for tn in t_names:
                        py_tool_ann_vars[tn] = (ro_v, destr_v, st_v)
                _, sch_st = _resolve_py_schema_node(stmt.value, py_schema_vars, py_func_defs)
                for tn in t_names:
                    py_schema_vars[tn] = sch_st

    has_mcp_py_import_file = "mcp" in imported_modules or "fastmcp" in imported_modules
    tool_decorator_call_ids: set[int] = set()
    consumed_mcp_dict_ids: set[int] = set()
    for fn_cand in reachable_nodes:
        if isinstance(fn_cand, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in fn_cand.decorator_list:
                if isinstance(dec, ast.Call):
                    d_name = _get_call_name(dec.func)
                    if d_name.endswith(".tool"):
                        d_recv = d_name.rsplit(".", 1)[0].lower()
                        d_kws = {k.arg for k in dec.keywords if k.arg}
                        d_mcp_kw = bool(
                            {"annotations", "inputSchema", "input_schema", "readOnlyHint", "destructiveHint", "read_only_hint", "destructive_hint"}
                            & d_kws
                        )
                        if any(tok in d_recv for tok in ("mcp", "server", "fastmcp")) or d_mcp_kw or has_mcp_py_import_file:
                            tool_decorator_call_ids.add(id(dec))
                            # R6-14: Never double-count nested annotations/schema dicts inside already-counted MCP decorators
                            for sub_d in ast.walk(dec):
                                if isinstance(sub_d, ast.Dict):
                                    consumed_mcp_dict_ids.add(id(sub_d))

    # R6-16: Pre-collect env lookup AST node IDs wrapped in a non-empty literal fallback (`or` / ternary `IfExp`)
    def _extract_secret_env_var_from_expr(expr: ast.AST) -> str:
        if isinstance(expr, ast.Call):
            rc = _resolve_alias(_get_call_name(expr.func), alias_map)
            if rc in ("os.getenv", "os.environ.get", "django_environ_env", "django_environ_env.str", "decouple.config") and expr.args:
                k_lit = _literal_str(expr.args[0])
                if k_lit and _is_secret_env_var_name(k_lit):
                    return k_lit
        elif isinstance(expr, ast.Subscript):
            if _resolve_alias(_get_call_name(expr.value), alias_map) == "os.environ":
                k_lit = _literal_str(expr.slice)
                if k_lit and _is_secret_env_var_name(k_lit):
                    return k_lit
        return ""

    # Build parent map and scope lookup early so R8-25/R8-29 can inspect enclosing functions
    seen_keys: set[tuple[Any, ...]] = set()
    parent_map: dict[int, ast.AST] = {}
    for p_node in ast.walk(tree):
        for child in ast.iter_child_nodes(p_node):
            parent_map[id(child)] = p_node

    def _enclosing_func_id(n: ast.AST) -> int | None:
        cur = parent_map.get(id(n))
        while cur is not None:
            if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef)):
                return id(cur)
            cur = parent_map.get(id(cur))
        return None

    _LEXICAL_SCOPE_TYPES = (
        ast.FunctionDef,
        ast.AsyncFunctionDef,
        ast.ClassDef,
        ast.Lambda,
        ast.ListComp,
        ast.SetComp,
        ast.DictComp,
        ast.GeneratorExp,
    )

    def _enclosing_lexical_scope_chain(n: ast.AST) -> list[int | None]:
        """R9-27: Return lexical scope IDs from innermost to outermost (module = None).
        Per Python scoping, a ClassDef scope is only visible to statements directly inside it (not nested functions)."""
        chain: list[int | None] = []
        cur = parent_map.get(id(n))
        passed_func = False
        while cur is not None:
            if isinstance(cur, ast.ClassDef):
                if not passed_func:
                    chain.append(id(cur))
            elif isinstance(cur, _LEXICAL_SCOPE_TYPES):
                chain.append(id(cur))
                if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                    passed_func = True
            cur = parent_map.get(id(cur))
        chain.append(None)
        return chain

    def _nearest_scope_id(n: ast.AST) -> int | None:
        cur = parent_map.get(id(n))
        while cur is not None:
            if isinstance(cur, _LEXICAL_SCOPE_TYPES):
                return id(cur)
            cur = parent_map.get(id(cur))
        return None

    def _collect_target_names(target: ast.AST | None) -> set[str]:
        out_names: set[str] = set()
        if target is None:
            return out_names
        if isinstance(target, ast.Name):
            out_names.add(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                out_names.update(_collect_target_names(elt))
        elif isinstance(target, ast.Starred):
            out_names.update(_collect_target_names(target.value))
        return out_names

    # R7-2, R8-29, R9-27: Track env-bound names & shadowing local bindings per lexical scope (with closure inheritance)
    env_var_bound_by_scope: dict[int | None, dict[str, str]] = {}
    shadowed_names_by_scope: dict[int | None, set[str]] = {}
    talisman_bound_names: set[str] = set()
    for rn in reachable_nodes:
        if isinstance(rn, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            pnames = {a.arg for a in rn.args.args + rn.args.posonlyargs + rn.args.kwonlyargs}
            if rn.args.vararg:
                pnames.add(rn.args.vararg.arg)
            if rn.args.kwarg:
                pnames.add(rn.args.kwarg.arg)
            shadowed_names_by_scope.setdefault(id(rn), set()).update(pnames)
        elif isinstance(rn, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            cnames: set[str] = set()
            for gen in rn.generators:
                cnames.update(_collect_target_names(gen.target))
            shadowed_names_by_scope.setdefault(id(rn), set()).update(cnames)
        elif isinstance(rn, (ast.For, ast.AsyncFor)):
            sc_id = _nearest_scope_id(rn)
            shadowed_names_by_scope.setdefault(sc_id, set()).update(_collect_target_names(rn.target))
        elif isinstance(rn, (ast.With, ast.AsyncWith)):
            sc_id = _nearest_scope_id(rn)
            for wi in rn.items:
                if wi.optional_vars is not None:
                    shadowed_names_by_scope.setdefault(sc_id, set()).update(_collect_target_names(wi.optional_vars))
        elif isinstance(rn, ast.ExceptHandler) and rn.name:
            sc_id = _nearest_scope_id(rn)
            shadowed_names_by_scope.setdefault(sc_id, set()).add(rn.name)
        elif isinstance(rn, ast.NamedExpr):
            sc_id = _nearest_scope_id(rn)
            ev = _extract_secret_env_var_from_expr(rn.value)
            if ev and isinstance(rn.target, ast.Name):
                env_var_bound_by_scope.setdefault(sc_id, {})[rn.target.id] = ev
            else:
                shadowed_names_by_scope.setdefault(sc_id, set()).update(_collect_target_names(rn.target))
        elif isinstance(rn, (ast.Assign, ast.AnnAssign)) and rn.value is not None:
            ev = _extract_secret_env_var_from_expr(rn.value)
            tgts = rn.targets if isinstance(rn, ast.Assign) else [rn.target]
            sc_id = _nearest_scope_id(rn)
            if ev:
                sc_map = env_var_bound_by_scope.setdefault(sc_id, {})
                for t in tgts:
                    if isinstance(t, ast.Name):
                        sc_map[t.id] = ev
            else:
                sh_set = shadowed_names_by_scope.setdefault(sc_id, set())
                for t in tgts:
                    sh_set.update(_collect_target_names(t))
            # R8-23: Track names bound to `Talisman(...)` so `.init_app(...)` kwargs are evaluated
            if isinstance(rn.value, ast.Call) and ("flask_talisman" in imported_modules or _resolve_alias(_get_call_name(rn.value.func), alias_map).startswith("flask_talisman.")):
                if _get_call_name(rn.value.func).split(".")[-1] == "Talisman":
                    for t in tgts:
                        if isinstance(t, ast.Name):
                            talisman_bound_names.add(t.id)

    def _extract_secret_env_var_or_bound(expr: ast.AST, origin_node: ast.AST) -> str:
        direct = _extract_secret_env_var_from_expr(expr)
        if direct:
            return direct
        if isinstance(expr, ast.Name):
            for sc_id in _enclosing_lexical_scope_chain(origin_node):
                local_ev = env_var_bound_by_scope.get(sc_id, {}).get(expr.id, "")
                if local_ev:
                    return local_ev
                if expr.id in shadowed_names_by_scope.get(sc_id, set()):
                    return ""
        return ""

    # R8-25, R9-22, R9-25, R10-19 (Python): Detect unresolved mutations/unpacking/elements on returned tool lists, tool lists, and FastMCP bulk registration
    def _is_py_mcp_tool_call_node(expr: ast.AST) -> bool:
        if not isinstance(expr, ast.Call):
            return False
        cn = _get_call_name(expr.func)
        rc = _resolve_alias(cn, alias_map)
        if cn in ("ToolAnnotations", "types.ToolAnnotations") or rc.endswith(".ToolAnnotations"):
            return False
        return (
            cn.endswith((".Tool", ".registerTool"))
            or cn == "Tool"
            or rc in ("mcp.types.Tool", "fastmcp.types.Tool")
            or any(kw.arg in ("inputSchema", "input_schema") for kw in expr.keywords)
        )

    def _is_py_mcp_tool_dict_node(expr: ast.AST) -> bool:
        if not isinstance(expr, ast.Dict):
            return False
        ks = {_literal_str(k) for k in expr.keys if _literal_str(k)}
        return "inputSchema" in ks or bool({"readOnlyHint", "destructiveHint"} & ks)

    def _decorator_call_name(dec: ast.AST) -> str:
        if isinstance(dec, ast.Call):
            return _get_call_name(dec.func)
        return _get_call_name(dec)

    # Track `from <mod> import <sym>` (resolving relative imports against current package) for cross-file tool const/list resolution (R10-19, R11-10)
    mod_dotted = rel_path[:-3].replace("/", ".") if rel_path.endswith(".py") else rel_path.replace("/", ".")
    is_pkg_init = mod_dotted.endswith(".__init__")
    if is_pkg_init:
        mod_dotted = mod_dotted[: -len(".__init__")]
    pkg_parts = mod_dotted.split(".") if is_pkg_init else mod_dotted.split(".")[:-1]
    from_imported_syms: dict[str, tuple[str, str]] = {}
    for rn in reachable_nodes:
        if isinstance(rn, ast.ImportFrom):
            lvl = getattr(rn, "level", 0) or 0
            if lvl > 0:
                up = lvl - 1
                base_parts = pkg_parts[: len(pkg_parts) - up] if up <= len(pkg_parts) else []
                if rn.module:
                    mod_nm = ".".join(base_parts + rn.module.split("."))
                else:
                    mod_nm = ".".join(base_parts)
            else:
                mod_nm = rn.module or ""
            for a in rn.names:
                if a.name != "*":
                    from_imported_syms[a.asname or a.name] = (mod_nm, a.name)

    # R11-10: Collect both module-level AND function-local `t1 = Tool(...)` bindings (scope-aware)
    scoped_tool_const_names: set[tuple[int | None, str]] = set()
    if has_mcp_py_import_file:
        for rn in reachable_nodes:
            if isinstance(rn, (ast.Assign, ast.AnnAssign)) and rn.value is not None:
                if _is_py_mcp_tool_call_node(rn.value) or _is_py_mcp_tool_dict_node(rn.value):
                    sc_id = _enclosing_func_id(rn)
                    tgts = rn.targets if isinstance(rn, ast.Assign) else [rn.target]
                    for t in tgts:
                        if isinstance(t, ast.Name):
                            scoped_tool_const_names.add((sc_id, t.id))
                            if sc_id is None and prod_py_tool_consts is not None:
                                prod_py_tool_consts.add((mod_dotted, t.id))

    def _is_local_tool_const_name(expr: ast.AST, sc_id: int | None) -> bool:
        if not isinstance(expr, ast.Name):
            return False
        if (sc_id, expr.id) in scoped_tool_const_names:
            return True
        if (None, expr.id) in scoped_tool_const_names:
            if sc_id is not None and expr.id in shadowed_names_by_scope.get(sc_id, set()):
                return False
            return True
        return False

    def _is_static_tool_elem(el: ast.AST, sc_id: int | None) -> bool:
        return (
            _is_py_mcp_tool_call_node(el)
            or _is_py_mcp_tool_dict_node(el)
            or _is_local_tool_const_name(el, sc_id)
        )

    # R11-10: Record module-level static tool lists (`TOOLS = [Tool(...), ...]`) for cross-file import resolution
    if has_mcp_py_import_file and prod_py_tool_lists is not None:
        for stmt in getattr(tree, "body", []):
            if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and isinstance(stmt.value, (ast.List, ast.Tuple)) and stmt.value.elts:
                if all(not isinstance(el, ast.Starred) and _is_static_tool_elem(el, None) for el in stmt.value.elts):
                    tgts = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                    for t in tgts:
                        if isinstance(t, ast.Name):
                            prod_py_tool_lists.add((mod_dotted, t.id))

    def _list_has_py_mcp_tool(lst: ast.List, sc_id: int | None = None) -> bool:
        return any(_is_static_tool_elem(el, sc_id) for el in lst.elts)

    def _emit_py_mcp_unresolved(
        ln_start: int,
        ln_end: int,
        reason: str,
        *,
        extra_meta: dict[str, Any] | None = None,
        dedup_tag: str = "",
    ) -> None:
        ukey = ("py_mcp_list_unres", ln_start, dedup_tag)
        if ukey not in seen_keys:
            seen_keys.add(ukey)
            meta: dict[str, Any] = {"unresolved_count": True}
            if extra_meta:
                meta.update(extra_meta)
            collector.add(
                domain="mcp_agent_tools",
                prefix="MCP",
                control_tags=["mcp_tool_count_unresolved"],
                summary=reason,
                signal="warning",
                file_path=rel_path,
                line_start=ln_start,
                line_end=ln_end or ln_start,
                file_sha256=file_sha256,
                lines=lines,
                metadata=meta,
            )

    def _check_tool_list_element(el: ast.AST, sc_id: int | None, owner_node: ast.AST) -> None:
        if isinstance(el, ast.Starred):
            ln_e = getattr(el, "lineno", getattr(owner_node, "lineno", 1))
            _emit_py_mcp_unresolved(
                ln_e,
                getattr(el, "end_lineno", ln_e),
                "MCP tool list uses starred unpacking (`*...`); MCP tool count could not be fully resolved statically.",
                dedup_tag="starred",
            )
            return
        if _is_py_mcp_tool_call_node(el) or _is_py_mcp_tool_dict_node(el) or _is_local_tool_const_name(el, sc_id):
            return
        ln_e = getattr(el, "lineno", getattr(owner_node, "lineno", 1))
        end_e = getattr(el, "end_lineno", ln_e)
        if (
            isinstance(el, ast.Name)
            and el.id in from_imported_syms
            and (sc_id is None or el.id not in shadowed_names_by_scope.get(sc_id, set()))
        ):
            imp_mod, imp_sym = from_imported_syms[el.id]
            _emit_py_mcp_unresolved(
                ln_e,
                end_e,
                f"MCP tool list includes imported symbol `{el.id}`; MCP tool count could not be fully resolved statically.",
                extra_meta={"candidate_tool_const_mod": imp_mod, "candidate_tool_const_sym": imp_sym},
                dedup_tag=f"elem_{el.id}",
            )
            return
        _emit_py_mcp_unresolved(
            ln_e,
            end_e,
            "MCP tool list includes a dynamically resolved or external member; MCP tool count could not be fully resolved statically.",
            dedup_tag=f"elem_{getattr(el, 'col_offset', 0)}",
        )

    list_tools_fn_ids: set[int] = set()
    py_tool_list_vars: set[tuple[int | None, str]] = set()
    py_tool_list_attrs: set[str] = set()
    py_class_tool_list_attrs: set[tuple[str, str]] = set()
    py_static_tool_list_helpers: set[str] = set()
    fastmcp_var_names: set[str] = set()
    has_mcp_server_import_file = any(
        m == "fastmcp" or m.startswith("fastmcp.") or m == "mcp.server" or m.startswith("mcp.server.")
        for m in imported_modules
    )
    if has_mcp_py_import_file:
        for rn in reachable_nodes:
            if isinstance(rn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if any("list_tools" in _decorator_call_name(d) for d in rn.decorator_list) or (
                    rn.name == "list_tools" and has_mcp_server_import_file
                ):
                    list_tools_fn_ids.add(id(rn))

        # R11-10: Identify same-file helper functions that only return a static list/tuple literal of tools
        for stmt in getattr(tree, "body", []):
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fn_sc_id = id(stmt)
                rets = [n for n in ast.walk(stmt) if isinstance(n, ast.Return) and n.value is not None]
                if rets and all(
                    isinstance(r_n.value, (ast.List, ast.Tuple))
                    and all(not isinstance(el, ast.Starred) and _is_static_tool_elem(el, fn_sc_id) for el in r_n.value.elts)
                    for r_n in rets
                ):
                    py_static_tool_list_helpers.add(stmt.name)

        # Collect variables assigned to `ast.List` per scope so `tools = [] ... return tools` is recognized as a tool list (R10-19)
        list_literal_assigned_vars: set[tuple[int | None, str]] = set()
        list_literal_assigned_attrs: set[str] = set()
        for rn in reachable_nodes:
            if isinstance(rn, (ast.Assign, ast.AnnAssign)) and isinstance(rn.value, ast.List):
                sc_id = _enclosing_func_id(rn)
                p_node_cls = parent_map.get(id(rn))
                in_class = isinstance(p_node_cls, ast.ClassDef)
                tgts = rn.targets if isinstance(rn, ast.Assign) else [rn.target]
                for t in tgts:
                    if isinstance(t, ast.Name):
                        list_literal_assigned_vars.add((sc_id, t.id))
                        if in_class:
                            list_literal_assigned_attrs.add(t.id)
                    elif isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == "self":
                        list_literal_assigned_attrs.add(t.attr)
            # Track FastMCP instances for `.mount(...)` / `.import_server(...)` detection (R10-19, R11-10)
            if isinstance(rn, (ast.Assign, ast.AnnAssign)) and isinstance(rn.value, ast.Call):
                fcn = _get_call_name(rn.value.func)
                frc = _resolve_alias(fcn, alias_map)
                if "FastMCP" in fcn or "fastmcp" in frc.lower():
                    tgts = rn.targets if isinstance(rn, ast.Assign) else [rn.target]
                    for t in tgts:
                        if isinstance(t, ast.Name):
                            fastmcp_var_names.add(t.id)

        # Pass 0 (R10-19): Any variable returned by a `list_tools` handler that was initialized as a list (`tools = []`) is a tool list
        for rn in reachable_nodes:
            if isinstance(rn, ast.Return) and rn.value is not None:
                sc_id = _enclosing_func_id(rn)
                if sc_id in list_tools_fn_ids:
                    if isinstance(rn.value, ast.Name):
                        if (sc_id, rn.value.id) in list_literal_assigned_vars:
                            py_tool_list_vars.add((sc_id, rn.value.id))
                        elif (None, rn.value.id) in list_literal_assigned_vars:
                            py_tool_list_vars.add((None, rn.value.id))
                    elif (
                        isinstance(rn.value, ast.Attribute)
                        and isinstance(rn.value.value, ast.Name)
                        and rn.value.value.id == "self"
                        and rn.value.attr in list_literal_assigned_attrs
                    ):
                        py_tool_list_attrs.add(rn.value.attr)

        def _is_known_tool_list_ref(expr: ast.AST, sc_id: int | None) -> bool:
            if isinstance(expr, ast.List):
                if _list_has_py_mcp_tool(expr, sc_id):
                    return True
                return any(isinstance(el, ast.Starred) and _is_known_tool_list_ref(el.value, sc_id) for el in expr.elts)
            if isinstance(expr, ast.Name):
                return (sc_id, expr.id) in py_tool_list_vars or (None, expr.id) in py_tool_list_vars
            if isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name):
                if expr.value.id == "self":
                    return expr.attr in py_tool_list_attrs or (None, expr.attr) in py_tool_list_vars
                if (expr.value.id, expr.attr) in py_class_tool_list_attrs:
                    return True
            if isinstance(expr, ast.Call):
                if isinstance(expr.func, ast.Name) and expr.func.id == "list" and len(expr.args) == 1:
                    return _is_known_tool_list_ref(expr.args[0], sc_id)
                if isinstance(expr.func, ast.Attribute) and expr.func.attr == "copy" and not expr.args:
                    return _is_known_tool_list_ref(expr.func.value, sc_id)
                if isinstance(expr.func, ast.Name) and expr.func.id in py_static_tool_list_helpers:
                    return True
            return False

        # Pass 1: Direct `[Tool(...), ...]` assignments at module, class, or function scope
        for rn in reachable_nodes:
            if isinstance(rn, (ast.Assign, ast.AnnAssign)) and isinstance(rn.value, ast.List):
                sc_id = _enclosing_func_id(rn)
                if _list_has_py_mcp_tool(rn.value, sc_id):
                    p_cls = parent_map.get(id(rn))
                    in_class = isinstance(p_cls, ast.ClassDef)
                    tgts = rn.targets if isinstance(rn, ast.Assign) else [rn.target]
                    for t in tgts:
                        if isinstance(t, ast.Name):
                            py_tool_list_vars.add((sc_id, t.id))
                            if in_class:
                                py_tool_list_attrs.add(t.id)
                                py_class_tool_list_attrs.add((p_cls.name, t.id))
                        elif isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == "self":
                            py_tool_list_attrs.add(t.attr)

        # Pass 2: Copies/aliases (`tools = list(TOOLS)`, `tools = TOOLS.copy()`, `tools = [*TOOLS]`, `tools = self.TOOLS`)
        for rn in reachable_nodes:
            if isinstance(rn, (ast.Assign, ast.AnnAssign)) and rn.value is not None:
                sc_id = _enclosing_func_id(rn)
                if _is_known_tool_list_ref(rn.value, sc_id):
                    tgts = rn.targets if isinstance(rn, ast.Assign) else [rn.target]
                    for t in tgts:
                        if isinstance(t, ast.Name):
                            py_tool_list_vars.add((sc_id, t.id))
                        elif isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == "self":
                            py_tool_list_attrs.add(t.attr)

        for rn in reachable_nodes:
            sc_id = _enclosing_func_id(rn)
            in_lt = sc_id in list_tools_fn_ids
            # (a) Direct `return <expr>` inside a `list_tools` handler (R9-22, R9-25, R10-19, R11-10)
            if isinstance(rn, ast.Return) and in_lt and rn.value is not None:
                rv = rn.value
                # R11-10: Unwrap `ListToolsResult(tools=<list>)`
                if isinstance(rv, ast.Call) and _get_call_name(rv.func).rsplit(".", 1)[-1] == "ListToolsResult":
                    ltr_kw = {k.arg: k.value for k in rv.keywords if k.arg}
                    unwrapped = ltr_kw.get("tools") if "tools" in ltr_kw else (rv.args[0] if rv.args else None)
                    if unwrapped is not None:
                        rv = unwrapped
                if isinstance(rv, ast.List):
                    for el in rv.elts:
                        _check_tool_list_element(el, sc_id, rv)
                elif isinstance(rv, ast.Tuple):
                    for el in rv.elts:
                        _check_tool_list_element(el, sc_id, rv)
                elif isinstance(rv, ast.BinOp) and isinstance(rv.op, ast.Add):
                    if isinstance(rv.left, ast.List) and isinstance(rv.right, ast.List):
                        for el in rv.left.elts + rv.right.elts:
                            _check_tool_list_element(el, sc_id, rv)
                    else:
                        ln_r = getattr(rv, "lineno", getattr(rn, "lineno", 1))
                        _emit_py_mcp_unresolved(
                            ln_r,
                            getattr(rv, "end_lineno", ln_r),
                            "MCP tool list concatenates an unresolved expression (`+ ...`); MCP tool count could not be fully resolved statically.",
                            dedup_tag="concat",
                        )
                elif isinstance(rv, ast.Name) and not _is_known_tool_list_ref(rv, sc_id):
                    ln_r = getattr(rv, "lineno", getattr(rn, "lineno", 1))
                    if rv.id in from_imported_syms and (sc_id is None or rv.id not in shadowed_names_by_scope.get(sc_id, set())):
                        imp_mod, imp_sym = from_imported_syms[rv.id]
                        _emit_py_mcp_unresolved(
                            ln_r,
                            getattr(rv, "end_lineno", ln_r),
                            f"MCP `list_tools` handler returns imported symbol `{rv.id}`; MCP tool count could not be fully resolved statically.",
                            extra_meta={"candidate_tool_list_mod": imp_mod, "candidate_tool_list_sym": imp_sym},
                            dedup_tag="ret_imp",
                        )
                    else:
                        _emit_py_mcp_unresolved(
                            ln_r,
                            getattr(rv, "end_lineno", ln_r),
                            "MCP `list_tools` handler returns a dynamic or external expression; MCP tool count could not be fully resolved statically.",
                            dedup_tag="ret_dyn",
                        )
                elif not _is_known_tool_list_ref(rv, sc_id):
                    ln_r = getattr(rv, "lineno", getattr(rn, "lineno", 1))
                    _emit_py_mcp_unresolved(
                        ln_r,
                        getattr(rv, "end_lineno", ln_r),
                        "MCP `list_tools` handler returns a dynamic or external expression; MCP tool count could not be fully resolved statically.",
                        dedup_tag="ret_dyn",
                    )
            # (b) Direct Tool-list expressions anywhere in the file (check every element!)
            elif isinstance(rn, ast.List) and _list_has_py_mcp_tool(rn, sc_id):
                for el in rn.elts:
                    _check_tool_list_element(el, sc_id, rn)
            elif isinstance(rn, ast.BinOp) and isinstance(rn.op, ast.Add):
                left_is_tl = _is_known_tool_list_ref(rn.left, sc_id)
                right_is_tl = _is_known_tool_list_ref(rn.right, sc_id)
                if (left_is_tl and not isinstance(rn.right, ast.List)) or (right_is_tl and not isinstance(rn.left, ast.List)):
                    ln_r = getattr(rn, "lineno", 1)
                    _emit_py_mcp_unresolved(
                        ln_r,
                        getattr(rn, "end_lineno", ln_r),
                        "MCP tool list concatenates an unresolved expression (`+ ...`); MCP tool count could not be fully resolved statically.",
                        dedup_tag="concat",
                    )
            elif isinstance(rn, ast.AugAssign) and isinstance(rn.op, ast.Add):
                if _is_known_tool_list_ref(rn.target, sc_id):
                    if isinstance(rn.value, (ast.List, ast.Tuple)):
                        for el in rn.value.elts:
                            _check_tool_list_element(el, sc_id, rn)
                    else:
                        ln_r = getattr(rn, "lineno", 1)
                        _emit_py_mcp_unresolved(
                            ln_r,
                            getattr(rn, "end_lineno", ln_r),
                            "MCP tool list augments with an unresolved expression (`+= ...`); MCP tool count could not be fully resolved statically.",
                            dedup_tag="iadd",
                        )
            elif isinstance(rn, ast.Call):
                # Tool list `.extend(...)`, `.append(x)`, `.insert(i, x)` (R10-19)
                if isinstance(rn.func, ast.Attribute) and _is_known_tool_list_ref(rn.func.value, sc_id):
                    m_attr = rn.func.attr
                    if m_attr == "extend":
                        if rn.args and isinstance(rn.args[0], (ast.List, ast.Tuple)):
                            for el in rn.args[0].elts:
                                _check_tool_list_element(el, sc_id, rn)
                        else:
                            ln_r = getattr(rn, "lineno", 1)
                            _emit_py_mcp_unresolved(
                                ln_r,
                                getattr(rn, "end_lineno", ln_r),
                                "MCP tool list calls `.extend(...)` with a non-literal iterable; MCP tool count could not be fully resolved statically.",
                                dedup_tag="extend",
                            )
                    elif m_attr == "append" and rn.args:
                        _check_tool_list_element(rn.args[0], sc_id, rn)
                    elif m_attr == "insert" and len(rn.args) >= 2:
                        _check_tool_list_element(rn.args[1], sc_id, rn)
                # FastMCP bulk registration (R10-19): `FastMCP.from_openapi`, `.from_fastapi`, `.as_proxy`, `.mount`, `.import_server`, `FastMCP(..., tools=[...])`
                fcn = _get_call_name(rn.func)
                frc = _resolve_alias(fcn, alias_map)
                if isinstance(rn.func, ast.Attribute) and rn.func.attr in ("from_openapi", "from_fastapi", "as_proxy"):
                    if "FastMCP" in fcn or "fastmcp" in frc.lower():
                        ln_r = getattr(rn, "lineno", 1)
                        _emit_py_mcp_unresolved(
                            ln_r,
                            getattr(rn, "end_lineno", ln_r),
                            f"FastMCP bulk tool registration via `{fcn}(...)`; MCP tool count could not be fully resolved statically.",
                            dedup_tag=f"fastmcp_{rn.func.attr}",
                        )
                elif isinstance(rn.func, ast.Attribute) and rn.func.attr in ("mount", "import_server"):
                    recv_n = _get_call_name(rn.func.value)
                    # R11-10: Only flag `.mount`/`.import_server` on receivers bound to `FastMCP(...)` (not Starlette/FastAPI)
                    if recv_n in fastmcp_var_names:
                        ln_r = getattr(rn, "lineno", 1)
                        _emit_py_mcp_unresolved(
                            ln_r,
                            getattr(rn, "end_lineno", ln_r),
                            f"FastMCP server composition via `{fcn}(...)`; MCP tool count could not be fully resolved statically.",
                            dedup_tag=f"fastmcp_{rn.func.attr}",
                        )
                elif fcn == "FastMCP" or fcn.endswith(".FastMCP") or frc.endswith(".FastMCP"):
                    for kw in rn.keywords:
                        if kw.arg == "tools" and not (
                            (isinstance(kw.value, ast.Constant) and kw.value.value is None)
                            or (isinstance(kw.value, (ast.List, ast.Tuple)) and len(kw.value.elts) == 0)
                        ):
                            ln_r = getattr(rn, "lineno", 1)
                            _emit_py_mcp_unresolved(
                                ln_r,
                                getattr(rn, "end_lineno", ln_r),
                                "FastMCP initialized with `tools=[...]` bulk registration; MCP tool count could not be fully resolved statically.",
                                dedup_tag="fastmcp_tools_kw",
                            )

    _PY_SAFE_ENV_CASTS = frozenset({"str", "bytes"})
    _PY_TYPING_CASTS = frozenset({"cast", "typing.cast", "typing_extensions.cast"})

    def _extract_py_nonempty_literal(expr: ast.AST | None) -> str | None:
        """R11-7: Extract a non-empty string literal from a plain constant, `+` concat, literal method call, or f-string."""
        if expr is None:
            return None
        ev = _eval_py_const(expr, const_map)
        if isinstance(ev, str) and ev.strip() != "":
            return ev
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            for side in (expr.left, expr.right):
                sv = _extract_py_nonempty_literal(side)
                if sv is not None:
                    return sv
        elif isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute):
            sv = _eval_py_const(expr.func.value, const_map)
            if isinstance(sv, str) and sv.strip() != "":
                return sv
        elif isinstance(expr, ast.JoinedStr):
            parts = [v.value for v in expr.values if isinstance(v, ast.Constant) and isinstance(v.value, str)]
            joined = "".join(parts)
            if joined.strip() != "":
                return joined
        return None

    def _find_propagating_secret_env_vars(
        expr: ast.AST,
        origin_node: ast.AST | None = None,
        *,
        allow_bound: bool = False,
    ) -> list[tuple[str, int | None]]:
        """R10-16, R10-18, R11-7: Return secret env lookups whose value directly propagates out of `expr`.
        Traverses parens, nested `or`, `:=`, ternary `body`/`orelse`, ANY method receiver (`expr.method(...)`),
        `str()`/`bytes()`, and `cast(T, expr)`; never enters arbitrary call arguments, `and`, ternary test, f-strings, or subscripts."""
        direct = _extract_secret_env_var_from_expr(expr)
        if direct:
            return [(direct, id(expr))]
        if allow_bound and origin_node is not None and isinstance(expr, ast.Name):
            bound_ev = _extract_secret_env_var_or_bound(expr, origin_node)
            if bound_ev:
                return [(bound_ev, None)]
        if isinstance(expr, ast.NamedExpr):
            return _find_propagating_secret_env_vars(expr.value, origin_node, allow_bound=allow_bound)
        if isinstance(expr, ast.IfExp):
            hits_if: list[tuple[str, int | None]] = []
            hits_if.extend(_find_propagating_secret_env_vars(expr.body, origin_node, allow_bound=allow_bound))
            hits_if.extend(_find_propagating_secret_env_vars(expr.orelse, origin_node, allow_bound=allow_bound))
            return hits_if
        if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.Or):
            hits: list[tuple[str, int | None]] = []
            for v in expr.values:
                hits.extend(_find_propagating_secret_env_vars(v, origin_node, allow_bound=allow_bound))
            return hits
        if isinstance(expr, ast.Call):
            if isinstance(expr.func, ast.Attribute):
                return _find_propagating_secret_env_vars(expr.func.value, origin_node, allow_bound=allow_bound)
            cname = _resolve_alias(_get_call_name(expr.func), alias_map)
            if cname in _PY_SAFE_ENV_CASTS and expr.args:
                return _find_propagating_secret_env_vars(expr.args[0], origin_node, allow_bound=allow_bound)
            if cname in _PY_TYPING_CASTS and len(expr.args) >= 2:
                return _find_propagating_secret_env_vars(expr.args[1], origin_node, allow_bound=allow_bound)
        return []

    fallback_wrapped_env_node_ids: set[int] = set()
    for rn in reachable_nodes:
        if isinstance(rn, ast.BoolOp) and isinstance(rn.op, ast.Or) and len(rn.values) >= 2:
            for i_v, val_n in enumerate(rn.values[:-1]):
                hits = _find_propagating_secret_env_vars(val_n, rn, allow_bound=True)
                if not hits:
                    continue
                has_later_lit = any(_extract_py_nonempty_literal(rhs_n) is not None for rhs_n in rn.values[i_v + 1 :])
                if has_later_lit:
                    for _, nid in hits:
                        if nid is not None:
                            fallback_wrapped_env_node_ids.add(nid)
        elif isinstance(rn, ast.IfExp):
            else_ev = _extract_py_nonempty_literal(rn.orelse)
            body_ev = _extract_py_nonempty_literal(rn.body)
            if else_ev is not None:
                body_hits = _find_propagating_secret_env_vars(rn.body, rn, allow_bound=True)
                if body_hits:
                    body_var = body_hits[0][0]
                    for _, nid in body_hits:
                        if nid is not None:
                            fallback_wrapped_env_node_ids.add(nid)
                    if _extract_secret_env_var_from_expr(rn.test) == body_var:
                        fallback_wrapped_env_node_ids.add(id(rn.test))
            if body_ev is not None:
                else_hits = _find_propagating_secret_env_vars(rn.orelse, rn, allow_bound=True)
                if else_hits:
                    else_var = else_hits[0][0]
                    for _, nid in else_hits:
                        if nid is not None:
                            fallback_wrapped_env_node_ids.add(nid)
                    test_inner = (
                        rn.test.operand
                        if isinstance(rn.test, ast.UnaryOp) and isinstance(rn.test.op, ast.Not)
                        else rn.test
                    )
                    if _extract_secret_env_var_from_expr(test_inner) == else_var:
                        fallback_wrapped_env_node_ids.add(id(test_inner))

    # Pre-compute per-scope single-assigned list/tuple vars and Sequence/list type annotations for R5-3
    # + per-function parameter default values for R6-17 (`def get(url, verify_ssl=False): httpx.get(url, verify=verify_ssl)`)
    scope_seq_cache: dict[int, tuple[dict[str, ast.List | ast.Tuple], set[str]]] = {
        id(tree): _collect_scope_seq_vars(tree)
    }
    func_param_defaults: dict[int, dict[str, Any]] = {}
    for fn_n in reachable_nodes:
        if isinstance(fn_n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            scope_seq_cache[id(fn_n)] = _collect_scope_seq_vars(fn_n)
            p_defs: dict[str, Any] = {}
            pos_all = list(fn_n.args.posonlyargs) + list(fn_n.args.args)
            if fn_n.args.defaults:
                for p_arg, d_expr in zip(pos_all[-len(fn_n.args.defaults) :], fn_n.args.defaults):
                    dv = _eval_py_const(d_expr, const_map)
                    if dv is not _UNRESOLVED:
                        p_defs[p_arg.arg] = dv
            for p_arg, d_expr in zip(fn_n.args.kwonlyargs, fn_n.args.kw_defaults):
                if d_expr is not None:
                    dv = _eval_py_const(d_expr, const_map)
                    if dv is not _UNRESOLVED:
                        p_defs[p_arg.arg] = dv
            if p_defs:
                func_param_defaults[id(fn_n)] = p_defs

    # Track FastAPI Depends()/Security() usages, decorators, and auth scheme bindings (A-1)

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

    # seen_keys initialized above before R8-25 check

    for node in nodes_ordered:
        lineno = getattr(node, "lineno", 1)
        end_lineno = getattr(node, "end_lineno", lineno) or lineno

        # 1. Analyze Function / Method Calls
        if isinstance(node, ast.Call):
            call_name = _get_call_name(node.func)
            short_call = call_name.rsplit(".", 1)[-1]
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
                burl_lit = _literal_str(kw_map.get("base_url")) if has_custom_base_url else ""
                if burl_lit and _azure_openai_base_url_re.match(burl_lit.strip()):
                    tags = ["llm_sdk_detected", "enterprise_ai_endpoint", "azure_openai"]
                    summary = f"Azure OpenAI endpoint client initialized via `{call_name}(base_url=...)`."
                    provider = "azure_openai"
                    sig = "positive"
                elif has_custom_base_url:
                    tags = ["llm_sdk_detected", "openai_compatible_client", "llm_direct_commercial_client"]
                    summary = (
                        f"OpenAI-compatible SDK client initialized via `{call_name}(base_url=...)` "
                        "(custom endpoint; provider not assumed from SDK alone)."
                    )
                    provider = "openai_compatible"
                    sig = "info"
                else:
                    tags = ["llm_sdk_detected", "openai_sdk", "llm_direct_commercial_client"]
                    summary = f"OpenAI SDK client initialized via `{call_name}()`."
                    provider = "openai"
                    sig = "info"
                collector.add(
                    domain="llm_ai_sdk",
                    prefix="LLM",
                    control_tags=tags,
                    summary=summary,
                    signal=sig,
                    file_path=rel_path,
                    line_start=lineno,
                    line_end=end_lineno,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"provider": provider, "call": call_name, "custom_base_url": has_custom_base_url},
                )

            elif (
                call_name in ("AzureOpenAI", "AsyncAzureOpenAI", "openai.AzureOpenAI", "openai.AsyncAzureOpenAI")
                or _resolve_alias(call_name, alias_map) in ("openai.AzureOpenAI", "openai.AsyncAzureOpenAI")
            ):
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
                "AnthropicBedrock",
                "AsyncAnthropicBedrock",
                "anthropic.AnthropicBedrock",
                "anthropic.AsyncAnthropicBedrock",
                "AnthropicVertex",
                "AsyncAnthropicVertex",
                "anthropic.AnthropicVertex",
                "anthropic.AsyncAnthropicVertex",
            ):
                base_name = call_name.split(".")[-1]
                ent_map = {
                    "AzureChatOpenAI": ("azure_openai", "azure_openai", "Azure OpenAI (LangChain)"),
                    "ChatBedrock": ("aws_bedrock", "aws_bedrock", "AWS Bedrock (LangChain)"),
                    "ChatBedrockConverse": ("aws_bedrock", "aws_bedrock", "AWS Bedrock Converse (LangChain)"),
                    "ChatVertexAI": ("google_vertex_ai", "google_vertex_ai", "Google Vertex AI (LangChain)"),
                    "AnthropicBedrock": ("aws_bedrock", "aws_bedrock", "Anthropic on AWS Bedrock"),
                    "AsyncAnthropicBedrock": ("aws_bedrock", "aws_bedrock", "Anthropic on AWS Bedrock"),
                    "AnthropicVertex": ("google_vertex_ai", "google_vertex_ai", "Anthropic on Google Vertex AI"),
                    "AsyncAnthropicVertex": ("google_vertex_ai", "google_vertex_ai", "Anthropic on Google Vertex AI"),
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

            elif short_call == "init_chat_model":
                mp_raw = _literal_str(kw_map.get("model_provider"))
                mp_lit = mp_raw.strip().lower() if isinstance(mp_raw, str) else ""
                if mp_lit in _enterprise_init_chat_model_providers:
                    prov, prov_tag, label = _enterprise_init_chat_model_providers[mp_lit]
                    collector.add(
                        domain="llm_ai_sdk",
                        prefix="LLM",
                        control_tags=["llm_sdk_detected", "enterprise_ai_endpoint", prov_tag],
                        summary=f"Enterprise {label} client initialized via `{call_name}(..., model_provider='{mp_lit}')`.",
                        signal="positive",
                        file_path=rel_path,
                        line_start=lineno,
                        line_end=end_lineno,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"provider": prov, "call": call_name, "model_provider": mp_lit},
                    )
                else:
                    collector.add(
                        domain="llm_ai_sdk",
                        prefix="LLM",
                        control_tags=["llm_sdk_detected", "llm_direct_commercial_client"],
                        summary=f"Generic LangChain model loader `{call_name}()` invoked (provider may route to commercial APIs).",
                        signal="info",
                        file_path=rel_path,
                        line_start=lineno,
                        line_end=end_lineno,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"provider": "langchain_init_chat_model", "call": call_name},
                    )

            elif (
                low_name.endswith("boto3.client")
                or low_name == "boto3.client"
                or _resolve_alias(call_name, alias_map) == "boto3.client"
                or (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr == "client"
                    and isinstance(node.func.value, ast.Call)
                    and _resolve_alias(_get_call_name(node.func.value.func), alias_map) in ("boto3.Session", "boto3.session.Session")
                )
            ):
                service_name = _literal_str(node.args[0]) if node.args else _literal_str(kw_map.get("service_name"))
                if service_name in ("bedrock-runtime", "bedrock"):
                    collector.add(
                        domain="llm_ai_sdk",
                        prefix="LLM",
                        control_tags=["llm_sdk_detected", "enterprise_ai_endpoint", "aws_bedrock"],
                        summary=f"AWS Bedrock runtime SDK client initialized via `{call_name}('{service_name}')`.",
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
                        domain="secret_management",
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

            elif short_call == "SecretManagerServiceClient" or (
                short_call == "SecretClient" and ("azure" in imported_modules or "azure.keyvault" in imported_modules or "azure.keyvault.secrets" in imported_modules)
            ) or _resolve_alias(call_name, alias_map) == "hvac.Client":
                svc_label = (
                    "GCP Secret Manager"
                    if short_call == "SecretManagerServiceClient"
                    else ("Azure Key Vault" if short_call == "SecretClient" else "HashiCorp Vault")
                )
                counters["env_secret_reads"] += 1
                collector.add(
                    domain="secret_management",
                    prefix="SEC",
                    control_tags=["secret_manager_used"],
                    summary=f"{svc_label} client `{call_name}()` used for runtime credential retrieval.",
                    signal="positive",
                    file_path=rel_path,
                    line_start=lineno,
                    line_end=end_lineno,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"service": svc_label},
                )

            elif (
                _resolve_alias(call_name, alias_map) in ("django_environ_env", "django_environ_env.str", "decouple.config")
                or (short_call == "config" and "decouple" in imported_modules)
            ) and node.args:
                env_k = _literal_str(node.args[0])
                if env_k and _is_secret_env_var_name(env_k):
                    default_node = node.args[1] if len(node.args) >= 2 else kw_map.get("default")
                    def_val = _eval_py_const(default_node, const_map) if default_node is not None else None
                    if isinstance(def_val, str) and def_val.strip() != "":
                        key = ("env_fallback", lineno, env_k)
                        if key not in seen_keys:
                            seen_keys.add(key)
                            ext_lns = [const_def_lines[default_node.id]] if (isinstance(default_node, ast.Name) and default_node.id in const_def_lines) else None
                            collector.add(
                                domain="iac_encryption_infra",
                                prefix="SEC",
                                control_tags=["env_secret_literal_fallback"],
                                summary=f"Secret environment lookup `{env_k}` includes a non-empty literal default value.",
                                signal="warning",
                                file_path=rel_path,
                                line_start=lineno,
                                line_end=end_lineno,
                                file_sha256=file_sha256,
                                lines=lines,
                                metadata={"env_var": env_k},
                                explicit_secrets=[def_val],
                                extra_secret_lines=ext_lns,
                            )
                    elif id(node) not in fallback_wrapped_env_node_ids:
                        counters["env_secret_reads"] += 1
                        if env_secret_locations is not None:
                            env_secret_locations.append((rel_path, lineno, env_k, file_sha256, lines))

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

            # --- MCP / Agent Tool Definitions (A-1 & R5-1) ---
            if id(node) not in tool_decorator_call_ids:
                resolved_mcp_call = _resolve_alias(call_name, alias_map)
                has_mcp_py_import = "mcp" in imported_modules or "fastmcp" in imported_modules
                mcp_kw_present = bool(
                    {"annotations", "inputSchema", "input_schema", "readOnlyHint", "destructiveHint", "read_only_hint", "destructive_hint"}
                    & set(kw_map.keys())
                )
                is_mcp_tool_call = False
                # R5-1: NEVER count ToolAnnotations(...) value objects as tool definitions
                if call_name in ("ToolAnnotations", "types.ToolAnnotations") or resolved_mcp_call.endswith(".ToolAnnotations"):
                    is_mcp_tool_call = False
                elif resolved_mcp_call in ("mcp.types.Tool", "fastmcp.types.Tool") or (
                    call_name in ("Tool", "types.Tool", "mcp.types.Tool") and has_mcp_py_import
                ):
                    is_mcp_tool_call = has_mcp_py_import
                elif call_name.endswith((".tool", ".add_tool")):
                    receiver = call_name.rsplit(".", 1)[0].lower()
                    receiver_is_mcp = any(tok in receiver for tok in ("mcp", "server", "fastmcp"))
                    is_mcp_tool_call = receiver_is_mcp or mcp_kw_present or (has_mcp_py_import and bool(node.args or kw_map))

                if is_mcp_tool_call:
                    # R6-14: Never double-count nested dicts passed inside an already-counted MCP tool call
                    for sub_d in ast.walk(node):
                        if isinstance(sub_d, ast.Dict):
                            consumed_mcp_dict_ids.add(id(sub_d))

                    # R6-15 & R7-7: Halt count ONLY inside a loop/comprehension or wrapper function parameter (not straight-line Enum/const names)
                    in_loop_or_comp = False
                    enclosing_params: set[str] = set()
                    cur_anc = parent_map.get(id(node))
                    while cur_anc is not None:
                        if isinstance(cur_anc, (ast.For, ast.AsyncFor, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                            in_loop_or_comp = True
                        elif isinstance(cur_anc, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            for p_arg in list(cur_anc.args.posonlyargs) + list(cur_anc.args.args) + list(cur_anc.args.kwonlyargs):
                                enclosing_params.add(p_arg.arg)
                            if cur_anc.args.vararg is not None:
                                enclosing_params.add(cur_anc.args.vararg.arg)
                            if cur_anc.args.kwarg is not None:
                                enclosing_params.add(cur_anc.args.kwarg.arg)
                        cur_anc = parent_map.get(id(cur_anc))

                    name_node = kw_map.get("name") if "name" in kw_map else (node.args[0] if node.args else None)
                    name_eval = _eval_py_const(name_node, const_map) if name_node is not None else None

                    def _expr_uses_param(expr: ast.AST | None) -> bool:
                        if expr is None or not enclosing_params:
                            return False
                        cur_e: ast.AST | None = expr
                        while isinstance(cur_e, (ast.Attribute, ast.Subscript)):
                            cur_e = cur_e.value
                        return isinstance(cur_e, ast.Name) and cur_e.id in enclosing_params

                    parent_call = parent_map.get(id(node))
                    wrapper_param_call = _expr_uses_param(name_node) or (
                        isinstance(parent_call, ast.Call)
                        and parent_call.func is node
                        and any(_expr_uses_param(a) for a in parent_call.args)
                    )
                    count_unresolved = in_loop_or_comp or wrapper_param_call

                    ro_n = kw_map.get("readOnlyHint") if "readOnlyHint" in kw_map else kw_map.get("read_only_hint")
                    destr_n = kw_map.get("destructiveHint") if "destructiveHint" in kw_map else kw_map.get("destructive_hint")
                    call_has_kw_unpack = any(k.arg is None for k in node.keywords)
                    ro = _literal_bool(ro_n)
                    destr = _literal_bool(destr_n)
                    if _is_non_none_non_bool_ast(ro_n) or _is_non_none_non_bool_ast(destr_n):
                        ro, destr, ann_state = None, None, "unresolved"
                    elif ro is not None or destr is not None:
                        ann_state = "declared"
                    else:
                        ro, destr, ann_state = _extract_py_tool_annotations(
                            kw_map.get("annotations"), py_tool_ann_vars, py_tool_ann_helpers
                        )
                        if ann_state == "missing" and call_has_kw_unpack:
                            ann_state = "unresolved"

                    schema_node = kw_map.get("inputSchema") if "inputSchema" in kw_map else kw_map.get("input_schema")
                    if schema_node is None and call_name.endswith(".add_tool") and node.args:
                        # R7-7: Infer inputSchema from same-file function passed to `mcp.add_tool(fn)`
                        fn_arg = node.args[0]
                        if isinstance(fn_arg, ast.Name) and fn_arg.id in py_func_defs:
                            has_schema, schema_state, _ = _infer_py_decorated_tool_schema(py_func_defs[fn_arg.id])
                        else:
                            has_schema, schema_state = False, "unresolved"
                    elif schema_node is None and call_has_kw_unpack:
                        has_schema, schema_state = False, "unresolved"
                    else:
                        has_schema, schema_state = _resolve_py_schema_node(schema_node, py_schema_vars, py_func_defs)

                    tags = ["mcp_tool_defined"]
                    if count_unresolved:
                        tags.append("mcp_tool_count_unresolved")
                    if schema_state == "declared":
                        tags.append("mcp_input_schema")
                    elif schema_state == "unresolved":
                        tags.append("mcp_input_schema_unresolved")
                    if ann_state == "declared":
                        tags.append("mcp_tool_annotations")
                    elif ann_state == "unresolved":
                        tags.append("mcp_tool_annotations_unresolved")
                    if ro is True:
                        tags.append("mcp_readonly_boundary")
                    if destr is False:
                        tags.append("mcp_non_destructive_declared")
                    elif destr is True:
                        tags.append("mcp_destructive_tool_declared")

                    if isinstance(name_eval, str):
                        tool_name = name_eval
                    elif isinstance(name_node, (ast.Name, ast.Attribute)):
                        tool_name = _get_call_name(name_node) or call_name
                    else:
                        tool_name = call_name
                    key = ("mcp_call", lineno, getattr(node, "col_offset", 0))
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
                            signal="warning" if (destr is True or count_unresolved) else "positive",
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
                                "schema_state": schema_state,
                                "annotations_state": ann_state,
                                "unresolved_count": count_unresolved,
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
                resolved_seq_node: ast.List | ast.Tuple | None = None
                is_typed_seq_var = False
                if not shell_true:
                    if isinstance(cmd_arg, (ast.List, ast.Tuple)):
                        resolved_seq_node = cmd_arg
                    elif isinstance(cmd_arg, ast.Name):
                        fn_id = _enclosing_func_id(node)
                        fn_lists, fn_typed = scope_seq_cache.get(fn_id, ({}, set())) if fn_id is not None else ({}, set())
                        mod_lists, mod_typed = scope_seq_cache[id(tree)]
                        if cmd_arg.id in fn_lists:
                            resolved_seq_node = fn_lists[cmd_arg.id]
                        elif cmd_arg.id in fn_typed:
                            is_typed_seq_var = True
                        elif cmd_arg.id in mod_lists:
                            resolved_seq_node = mod_lists[cmd_arg.id]
                        elif cmd_arg.id in mod_typed:
                            is_typed_seq_var = True

                is_safe_argv_list = (resolved_seq_node is not None or is_typed_seq_var) and not shell_true
                invokes_shell_argv = False
                shell_exe_disp = ""
                if resolved_seq_node is not None and resolved_seq_node.elts:
                    first_lit = _literal_str(resolved_seq_node.elts[0])
                    if first_lit is not None:
                        exe_base = first_lit.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
                        rest_lits = {(_literal_str(el) or "").lower() for el in resolved_seq_node.elts[1:]}
                        if exe_base in _SHELL_EXECUTABLES and bool(rest_lits & _SHELL_EXEC_FLAGS):
                            invokes_shell_argv = True
                            shell_exe_disp = first_lit
                if invokes_shell_argv:
                    is_dangerous = True
                    danger_reason = (
                        f"Subprocess shell invocation `{resolved_call}(['{shell_exe_disp}', '-c', ...])` detected."
                    )
                elif is_safe_argv_list:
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
                    arg_kind = "variable" if isinstance(cmd_arg, ast.Name) else "expression"
                    danger_reason = (
                        f"Subprocess execution `{resolved_call}()` detected"
                        + (
                            " with `shell=True` (high command-injection risk)."
                            if shell_true
                            else f" with a non-literal command argument ({arg_kind}; list vs. string not resolved)."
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
                    prefix="EXEC",
                    control_tags=["dangerous_execution", "exec_surface"],
                    summary=danger_reason,
                    signal="risk",
                    file_path=rel_path,
                    line_start=lineno,
                    line_end=end_lineno,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"call": resolved_call or call_name},
                )

            # --- TLS Verification Disabled Detection (S-2 & R5-5: verify=False, sslmode='disable') ---
            sslmode_kw = kw_map.get("sslmode")
            sslmode_lit = _literal_str(sslmode_kw) if sslmode_kw is not None else None
            if sslmode_lit is not None and sslmode_lit.strip().lower() == "disable":
                key = ("tls_disabled", lineno)
                if key not in seen_keys:
                    seen_keys.add(key)
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="TLS",
                        control_tags=["transit_encryption_disabled"],
                        summary=f"Database/client call `{call_name}()` disables TLS via `sslmode='disable'`.",
                        signal="risk",
                        file_path=rel_path,
                        line_start=lineno,
                        line_end=end_lineno,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"call": call_name, "sslmode": "disable"},
                    )

            # R6-17 & R7-3: Detect verify=False/0, verify_ssl=False/0 (tls_verification_disabled) and ssl=False/0 (transit_encryption_disabled)
            tls_off_detail = ""
            tls_off_key = ""
            fn_id_tls = _enclosing_func_id(node)
            fn_pdefs = func_param_defaults.get(fn_id_tls, {}) if fn_id_tls is not None else {}
            for tk in ("verify", "verify_ssl", "ssl"):
                tv_node = kw_map.get(tk)
                if tv_node is not None:
                    tv = _eval_py_const(tv_node, const_map)
                    if tv is _UNRESOLVED and isinstance(tv_node, ast.Name) and tv_node.id in fn_pdefs:
                        tv = fn_pdefs[tv_node.id]
                    if tv is False or (isinstance(tv, int) and tv == 0):
                        tls_off_detail = f"{tk}={tv!r}"
                        tls_off_key = tk
                        break
            if not tls_off_detail:
                for kw_splat in node.keywords:
                    if kw_splat.arg is None:
                        sv = _eval_py_const(kw_splat.value, const_map)
                        if isinstance(sv, dict):
                            for tk in ("verify", "verify_ssl", "ssl"):
                                if tk in sv and (sv[tk] is False or (isinstance(sv[tk], int) and sv[tk] == 0)):
                                    tls_off_detail = f"**{{{tk!r}: {sv[tk]!r}}}"
                                    tls_off_key = tk
                                    break
                        if tls_off_detail:
                            break
            if tls_off_detail:
                # R8-27: aiohttp HTTP methods and TCPConnector `ssl=False` disable certificate verification (not datastore transit encryption)
                is_http_ssl_verify = tls_off_key == "ssl" and short_call in (
                    "get",
                    "post",
                    "put",
                    "patch",
                    "delete",
                    "head",
                    "options",
                    "request",
                    "ws_connect",
                    "TCPConnector",
                )
                tls_tag = "transit_encryption_disabled" if (tls_off_key == "ssl" and not is_http_ssl_verify) else "tls_verification_disabled"
                tls_msg = (
                    f"Transit encryption disabled (`{tls_off_detail}`) in `{resolved_call or call_name}()`."
                    if tls_tag == "transit_encryption_disabled"
                    else f"TLS certificate verification disabled (`{tls_off_detail}`) in `{resolved_call or call_name}()`."
                )
                key = ("tls_disabled", tls_tag, lineno)
                if key not in seen_keys:
                    seen_keys.add(key)
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="TLS",
                        control_tags=[tls_tag],
                        summary=tls_msg,
                        signal="risk",
                        file_path=rel_path,
                        line_start=lineno,
                        line_end=end_lineno,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"call": resolved_call or call_name, "detail": tls_off_detail},
                    )
            cert_reqs_kw = kw_map.get("cert_reqs")
            cert_reqs_val = _eval_py_const(cert_reqs_kw, const_map) if cert_reqs_kw is not None else None
            if isinstance(cert_reqs_val, str) and cert_reqs_val.strip().upper() == "CERT_NONE":
                key = ("tls_disabled", lineno)
                if key not in seen_keys:
                    seen_keys.add(key)
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="TLS",
                        control_tags=["tls_verification_disabled"],
                        summary=f"TLS certificate requirement disabled (`cert_reqs='CERT_NONE'`) in `{resolved_call or call_name}()`.",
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

            # --- Authentication & RBAC Detection (S-3, R5-15, R5-18, R5-19) ---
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
                resolved_call in (
                    "jwt.decode",
                    "jwt.decode_complete",
                    "jose.jwt.decode",
                    "PyJWT.decode",
                    "PyJWT.decode_complete",
                    "pyjwt.decode",
                    "pyjwt.decode_complete",
                    "jwt.api_jwt.decode",
                    "jwt.api_jwt.decode_complete",
                )
                or resolved_call.lower().endswith((".jwt.decode", ".jwt.decode_complete", ".api_jwt.decode", ".api_jwt.decode_complete"))
                or (
                    isinstance(node.func, ast.Attribute)
                    and node.func.attr in ("decode", "decode_complete")
                    and isinstance(node.func.value, ast.Call)
                    and _resolve_alias(_get_call_name(node.func.value.func), alias_map) in ("PyJWT", "jwt.PyJWT", "jwt.api_jwt.PyJWT")
                )
            ):
                jwt_call_label = resolved_call or (
                    f"{_resolve_alias(_get_call_name(node.func.value.func), alias_map)}().{node.func.attr}"
                    if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Call)
                    else call_name
                )
                key = ("auth", lineno, getattr(node, "col_offset", 0))
                if key not in seen_keys:
                    seen_keys.add(key)
                    insecure_jwt = False
                    unresolved_jwt = False
                    unresolved_algs_only = False

                    # R5-15: Evaluate **kwargs splats (resolve module-level dict literal or mark unresolved)
                    splat_dicts: list[dict[str, Any]] = []
                    for kw in node.keywords:
                        if kw.arg is None:
                            if isinstance(kw.value, ast.Name) and kw.value.id in mutated_insecure_jwt_dicts:
                                insecure_jwt = True
                                continue
                            s_val = _eval_py_const(kw.value, const_map)
                            if isinstance(s_val, dict):
                                splat_dicts.append(s_val)
                            else:
                                unresolved_jwt = True

                    verify_arg = kw_map.get("verify")
                    if verify_arg is not None:
                        v_val = _eval_py_const(verify_arg, const_map)
                        if v_val is _UNRESOLVED:
                            unresolved_jwt = True
                        elif v_val is False or v_val == 0:
                            insecure_jwt = True
                    # R6-18: PyJWT 1.x positional `verify=False` as 3rd positional arg (`jwt.decode(t, key, False)`)
                    if len(node.args) >= 3:
                        pos3_val = _eval_py_const(node.args[2], const_map)
                        if pos3_val is False or (isinstance(pos3_val, int) and not isinstance(pos3_val, bool) and pos3_val == 0):
                            insecure_jwt = True
                    for sd in splat_dicts:
                        if "verify" in sd:
                            v2 = sd["verify"]
                            if v2 is False or v2 == 0:
                                insecure_jwt = True

                    # R5-15 & R6-18: Read `options` from keyword arg, 4th positional arg, OR **kwargs dict; flag mutated dicts
                    opts_arg = kw_map.get("options")
                    if opts_arg is None and len(node.args) >= 4:
                        opts_arg = node.args[3]
                    if opts_arg is not None:
                        if isinstance(opts_arg, ast.Name) and opts_arg.id in mutated_insecure_jwt_dicts:
                            insecure_jwt = True
                        else:
                            o_val = _eval_py_const(opts_arg, const_map)
                            if o_val is _UNRESOLVED or not isinstance(o_val, dict):
                                unresolved_jwt = True
                            else:
                                vs = o_val.get("verify_signature", True)
                                if vs is False or vs == 0:
                                    insecure_jwt = True
                    for sd in splat_dicts:
                        if "options" in sd:
                            o2 = sd["options"]
                            if not isinstance(o2, dict):
                                unresolved_jwt = True
                            elif o2.get("verify_signature", True) in (False, 0):
                                insecure_jwt = True

                    algs_arg = kw_map.get("algorithms")
                    if algs_arg is None and len(node.args) >= 3:
                        # Avoid double-treating boolean False (PyJWT 1.x positional verify) as algorithms
                        pos3_check = _eval_py_const(node.args[2], const_map)
                        if not isinstance(pos3_check, bool):
                            algs_arg = node.args[2]
                    algs_unresolved = False
                    if algs_arg is not None:
                        a_val = _eval_py_const(algs_arg, const_map)
                        if a_val is _UNRESOLVED:
                            algs_unresolved = True
                            unresolved_jwt = True
                        elif isinstance(a_val, (list, tuple, set)):
                            if any(isinstance(x, str) and x.lower() == "none" for x in a_val):
                                insecure_jwt = True
                        elif isinstance(a_val, str) and a_val.lower() == "none":
                            insecure_jwt = True
                    for sd in splat_dicts:
                        if "algorithms" in sd:
                            a2 = sd["algorithms"]
                            if isinstance(a2, (list, tuple, set)):
                                if any(isinstance(x, str) and x.lower() == "none" for x in a2):
                                    insecure_jwt = True
                            elif isinstance(a2, str) and a2.lower() == "none":
                                insecure_jwt = True

                    if algs_unresolved and not insecure_jwt and not (
                        (verify_arg is not None and _eval_py_const(verify_arg, const_map) is _UNRESOLVED)
                        or (opts_arg is not None and _eval_py_const(opts_arg, const_map) is _UNRESOLVED)
                        or any(kw.arg is None and not isinstance(_eval_py_const(kw.value, const_map), dict) for kw in node.keywords)
                    ):
                        unresolved_algs_only = True

                    if insecure_jwt:
                        collector.add(
                            domain="auth_access_control",
                            prefix="IAM",
                            control_tags=["insecure_jwt_verification"],
                            summary=(
                                f"Insecure JWT decoding via `{jwt_call_label}()` detected "
                                f"(`verify_signature=False`, `verify=False`, or `alg=none`)."
                            ),
                            signal="risk",
                            file_path=rel_path,
                            line_start=lineno,
                            line_end=end_lineno,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"mechanism": jwt_call_label, "insecure": True},
                        )
                    elif unresolved_jwt:
                        collector.add(
                            domain="auth_access_control",
                            prefix="IAM",
                            control_tags=["jwt_verification_unresolved"],
                            summary=(
                                f'JWT decode call `{jwt_call_label}()` uses non-literal algorithm list; confirm it excludes "none".'
                                if unresolved_algs_only
                                else (
                                    f"JWT decode call `{jwt_call_label}()` uses non-literal or mutated `options`, `algorithms`, or `verify` "
                                    "arguments that could not be statically resolved."
                                )
                            ),
                            signal="warning",
                            file_path=rel_path,
                            line_start=lineno,
                            line_end=end_lineno,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={
                                "mechanism": jwt_call_label,
                                "unresolved": True,
                                "unresolved_algorithms": unresolved_algs_only,
                            },
                        )
                    else:
                        collector.add(
                            domain="auth_access_control",
                            prefix="IAM",
                            control_tags=["auth_jwt_oauth"],
                            summary=f"JWT signature decoding pattern detected via `{jwt_call_label}()`.",
                            signal="positive",
                            file_path=rel_path,
                            line_start=lineno,
                            line_end=end_lineno,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"mechanism": jwt_call_label},
                        )

            if _is_rbac_guard_name(short_call):
                enc_fn_node: ast.FunctionDef | ast.AsyncFunctionDef | None = None
                cur_p = parent_map.get(id(node))
                while cur_p is not None:
                    if isinstance(cur_p, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        enc_fn_node = cur_p
                        break
                    cur_p = parent_map.get(id(cur_p))
                enc_fn = enc_fn_node.name if enc_fn_node is not None else None
                is_self_call = enc_fn is not None and enc_fn.lower() == short_call.lower()
                enc_is_route = False
                if enc_fn_node is not None and enc_fn_node.decorator_list:
                    for ed in enc_fn_node.decorator_list:
                        ed_name = _get_call_name(ed.func if isinstance(ed, ast.Call) else ed).lower()
                        ed_tail = ed_name.rsplit(".", 1)[-1]
                        if ed_tail in ("get", "post", "put", "delete", "patch", "head", "options", "route", "api_route", "websocket", "action", "api_view"):
                            enc_is_route = True
                            break
                is_rbac_applied = (
                    id(node) in decorator_node_ids
                    or id(node) in dep_direct_call_ids
                    or (enc_is_route and not is_self_call)
                )
                if is_rbac_applied:
                    is_auth_lib = _is_authz_lib_symbol(resolved_call)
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
                        if _is_rbac_guard_name(arg_short):
                            arg_resolved = _resolve_alias(arg_name, alias_map)
                            is_auth_lib = _is_authz_lib_symbol(arg_resolved)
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

            # --- TLS / HTTPS Middleware (S-2, R5-24, R6-13, R8-23, R9-26: Starlette/FastAPI HTTPSRedirectMiddleware + Flask-Talisman ctor & init_app) ---
            is_talisman_ctor = short_call == "Talisman" and (
                "flask_talisman" in imported_modules or resolved_call.startswith("flask_talisman.")
            )
            is_talisman_init_app = False
            if isinstance(node.func, ast.Attribute) and node.func.attr == "init_app":
                recv = node.func.value
                if isinstance(recv, ast.Name) and (
                    recv.id in talisman_bound_names or "talisman" in recv.id.lower()
                ):
                    is_talisman_init_app = True
                elif isinstance(recv, ast.Attribute) and "talisman" in recv.attr.lower():
                    is_talisman_init_app = True
                elif (
                    isinstance(recv, ast.Call)
                    and _get_call_name(recv.func).split(".")[-1] == "Talisman"
                    and (
                        "flask_talisman" in imported_modules
                        or _resolve_alias(_get_call_name(recv.func), alias_map).startswith("flask_talisman.")
                    )
                ):
                    is_talisman_init_app = True
            if is_talisman_ctor or is_talisman_init_app:
                key = ("https_mw", lineno, "init_app" if is_talisman_init_app else "ctor")
                if key not in seen_keys:
                    seen_keys.add(key)
                    talisman_disabled_or_unres = False
                    for t_opt in ("force_https", "strict_transport_security"):
                        if t_opt in kw_map:
                            tv = _eval_py_const(kw_map[t_opt], const_map)
                            if tv is not True:
                                talisman_disabled_or_unres = True
                    if any(kw.arg is None for kw in node.keywords):
                        talisman_disabled_or_unres = True
                    if talisman_disabled_or_unres:
                        collector.add(
                            domain="iac_encryption_infra",
                            prefix="TLS",
                            control_tags=["tls_middleware_disabled"],
                            summary="Flask-Talisman middleware disables or uses non-literal `force_https`/`strict_transport_security` options.",
                            signal="warning",
                            file_path=rel_path,
                            line_start=lineno,
                            line_end=end_lineno,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"middleware": "flask_talisman.Talisman", "disabled_or_unresolved": True},
                        )
                    elif is_talisman_ctor:
                        collector.add(
                            domain="iac_encryption_infra",
                            prefix="TLS",
                            control_tags=["encryption_in_transit", "tls_enforced", "https_redirect"],
                            summary="Flask-Talisman HTTPS/HSTS security middleware applied via `Talisman()`.",
                            signal="positive",
                            file_path=rel_path,
                            line_start=lineno,
                            line_end=end_lineno,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"middleware": "flask_talisman.Talisman"},
                        )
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

            # --- Environment-based Secret Loading (S-3, R6-16, R8-20: support keyword `key=` and any non-empty literal default) ---
            if resolved_call in ("os.getenv", "os.environ.get", "os.environ.setdefault"):
                arg0 = _literal_str(node.args[0]) if node.args else _literal_str(kw_map.get("key"))
                if arg0 and _is_secret_env_var_name(arg0):
                    default_node = node.args[1] if len(node.args) >= 2 else kw_map.get("default")
                    default_eval = _eval_py_const(default_node, const_map) if default_node is not None else None
                    if isinstance(default_eval, str) and default_eval.strip() != "":
                        key = ("env_fallback", lineno, arg0)
                        if key not in seen_keys:
                            seen_keys.add(key)
                            ext_lns = [const_def_lines[default_node.id]] if (isinstance(default_node, ast.Name) and default_node.id in const_def_lines) else None
                            collector.add(
                                domain="iac_encryption_infra",
                                prefix="SEC",
                                control_tags=["env_secret_literal_fallback"],
                                summary=f"Secret environment lookup `{arg0}` includes a non-empty literal default value.",
                                signal="warning",
                                file_path=rel_path,
                                line_start=lineno,
                                line_end=end_lineno,
                                file_sha256=file_sha256,
                                lines=lines,
                                metadata={"env_var": arg0},
                                explicit_secrets=[default_eval],
                                extra_secret_lines=ext_lns,
                            )
                    elif resolved_call in ("os.getenv", "os.environ.get") and id(node) not in fallback_wrapped_env_node_ids:
                        counters["env_secret_reads"] += 1
                        if env_secret_locations is not None:
                            env_secret_locations.append((rel_path, lineno, arg0, file_sha256, lines))

        # 1b. Environment-based Secret Loading via os.environ["..."] (Load context only, word-boundary)
        elif isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load):
            base_name = _resolve_alias(_get_call_name(node.value), alias_map)
            if base_name == "os.environ" and id(node) not in fallback_wrapped_env_node_ids:
                key_lit = _literal_str(node.slice)
                if key_lit and _is_secret_env_var_name(key_lit):
                    counters["env_secret_reads"] += 1
                    if env_secret_locations is not None:
                        env_secret_locations.append((rel_path, lineno, key_lit, file_sha256, lines))

        # 1c. Python `os.getenv("SECRET") or "<literal>"`, `(os.getenv("SECRET") or "").strip() or "<literal>"`, bound names, and ternary `IfExp` (S-3, R6-16, R10-16, R10-18, R11-7)
        elif isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or) and len(node.values) >= 2:
            for i_v, val_node in enumerate(node.values[:-1]):
                hits = _find_propagating_secret_env_vars(val_node, node, allow_bound=True)
                if not hits:
                    continue
                env_var_found = hits[0][0]
                for rhs_node in node.values[i_v + 1 :]:
                    rhs_eval = _extract_py_nonempty_literal(rhs_node)
                    if rhs_eval is not None:
                        key = ("env_fallback", lineno, env_var_found)
                        if key not in seen_keys:
                            seen_keys.add(key)
                            ext_lns = [const_def_lines[rhs_node.id]] if (isinstance(rhs_node, ast.Name) and rhs_node.id in const_def_lines) else None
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
                                explicit_secrets=[rhs_eval],
                                extra_secret_lines=ext_lns,
                            )
                        break
        elif isinstance(node, ast.IfExp):
            else_eval = _extract_py_nonempty_literal(node.orelse)
            body_eval = _extract_py_nonempty_literal(node.body)
            env_var_found = ""
            fb_lit = ""
            fb_const_node: ast.AST | None = None
            if else_eval is not None:
                body_hits = _find_propagating_secret_env_vars(node.body, node, allow_bound=True)
                if body_hits:
                    env_var_found = body_hits[0][0]
                    fb_lit = else_eval
                    fb_const_node = node.orelse
            elif body_eval is not None:
                else_hits = _find_propagating_secret_env_vars(node.orelse, node, allow_bound=True)
                if else_hits:
                    env_var_found = else_hits[0][0]
                    fb_lit = body_eval
                    fb_const_node = node.body
            if env_var_found and fb_lit:
                key = ("env_fallback", lineno, env_var_found)
                if key not in seen_keys:
                    seen_keys.add(key)
                    ext_lns = (
                        [const_def_lines[fb_const_node.id]]
                        if (isinstance(fb_const_node, ast.Name) and fb_const_node.id in const_def_lines)
                        else None
                    )
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="SEC",
                        control_tags=["env_secret_literal_fallback"],
                        summary=f"Secret environment lookup `{env_var_found}` falls back to a non-empty literal in a conditional expression.",
                        signal="warning",
                        file_path=rel_path,
                        line_start=lineno,
                        line_end=end_lineno,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"env_var": env_var_found},
                        explicit_secrets=[fb_lit],
                        extra_secret_lines=ext_lns,
                    )

        # 1d. ssl.CERT_NONE / ssl.PROTOCOL_TLSv1 / ssl.TLSVersion.TLSv1 / ssl._create_unverified_context references (S-2, R6-17, R7-3)
        elif isinstance(node, (ast.Attribute, ast.Name)):
            resolved_ref = _resolve_alias(_get_call_name(node), alias_map)
            if resolved_ref in (
                "ssl.CERT_NONE",
                "ssl.PROTOCOL_TLSv1",
                "ssl.PROTOCOL_TLSv1_1",
                "ssl.TLSVersion.TLSv1",
                "ssl.TLSVersion.TLSv1_1",
                "ssl._create_unverified_context",
            ):
                # R7-3 & R8-21: Skip ONLY when symbol is a direct operand of a comparison (stop immediately on ast.Call / ast.keyword)
                in_cmp_or_test = False
                cur_n: ast.AST = node
                while True:
                    p_n = parent_map.get(id(cur_n))
                    if p_n is None:
                        break
                    if isinstance(p_n, (ast.Call, ast.keyword)):
                        break
                    if isinstance(p_n, ast.Compare):
                        in_cmp_or_test = True
                        break
                    if isinstance(p_n, (ast.If, ast.While, ast.Assert, ast.IfExp)) and p_n.test is cur_n:
                        in_cmp_or_test = True
                        break
                    if isinstance(p_n, ast.stmt):
                        break
                    cur_n = p_n
                if not in_cmp_or_test:
                    is_legacy_proto = resolved_ref in (
                        "ssl.PROTOCOL_TLSv1",
                        "ssl.PROTOCOL_TLSv1_1",
                        "ssl.TLSVersion.TLSv1",
                        "ssl.TLSVersion.TLSv1_1",
                    )
                    ref_tag = "tls_legacy_protocol" if is_legacy_proto else "tls_verification_disabled"
                    ref_summary = (
                        f"Legacy TLS protocol version `{resolved_ref}` configured."
                        if is_legacy_proto
                        else f"TLS certificate verification disabled via `{resolved_ref}`."
                    )
                    key = ("tls_disabled", ref_tag, lineno)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        collector.add(
                            domain="iac_encryption_infra",
                            prefix="TLS",
                            control_tags=[ref_tag],
                            summary=ref_summary,
                            signal="risk",
                            file_path=rel_path,
                            line_start=lineno,
                            line_end=end_lineno,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"symbol": resolved_ref},
                        )

        # 1e. Attribute/class TLS disablement (`session.verify = False`, HTTP-client subclass `verify = False`, `ctx.check_hostname = False`) & Django SECURE_* (R5-13, R5-24, R6-17, R7-3)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            val_eval = _eval_py_const(node.value, const_map)
            is_falsy_bool = val_eval is False or (isinstance(val_eval, int) and not isinstance(val_eval, bool) and val_eval == 0)
            enclosing_cls = parent_map.get(id(node))
            in_http_client_cls = False
            if isinstance(enclosing_cls, ast.ClassDef) and enclosing_cls.bases:
                for b_expr in enclosing_cls.bases:
                    b_raw = _get_call_name(b_expr)
                    b_res = _resolve_alias(b_raw, alias_map)
                    b_short = b_res.rsplit(".", 1)[-1]
                    if b_res in (
                        "requests.Session",
                        "requests.sessions.Session",
                        "httpx.Client",
                        "httpx.AsyncClient",
                        "aiohttp.ClientSession",
                        "urllib3.PoolManager",
                        "urllib3.HTTPSConnectionPool",
                        "http.client.HTTPSConnection",
                        "ssl.SSLContext",
                    ) or b_short in (
                        "Session",
                        "ClientSession",
                        "PoolManager",
                        "HTTPAdapter",
                        "HTTPSConnection",
                        "SSLContext",
                    ) or b_short.endswith(("Session", "HttpClient", "HTTPClient", "PoolManager", "HTTPAdapter", "HTTPSConnection", "SSLContext")):
                        in_http_client_cls = True
                        break
            for tgt in targets:
                if (
                    (isinstance(tgt, ast.Attribute) and tgt.attr in ("verify", "check_hostname"))
                    or (in_http_client_cls and isinstance(tgt, ast.Name) and tgt.id in ("verify", "check_hostname"))
                ) and is_falsy_bool:
                    key = ("tls_disabled", "tls_verification_disabled", lineno)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        collector.add(
                            domain="iac_encryption_infra",
                            prefix="TLS",
                            control_tags=["tls_verification_disabled"],
                            summary=f"TLS verification disabled via `{_get_call_name(tgt)} = {val_eval!r}`.",
                            signal="risk",
                            file_path=rel_path,
                            line_start=lineno,
                            line_end=end_lineno,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"attribute": _get_call_name(tgt)},
                        )
                elif isinstance(tgt, ast.Name) and tgt.id == "SECURE_SSL_REDIRECT" and val_eval is True:
                    key = ("django_ssl", lineno)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        collector.add(
                            domain="iac_encryption_infra",
                            prefix="TLS",
                            control_tags=["encryption_in_transit", "tls_enforced", "https_redirect"],
                            summary="Django HTTPS redirect enabled (`SECURE_SSL_REDIRECT = True`).",
                            signal="positive",
                            file_path=rel_path,
                            line_start=lineno,
                            line_end=end_lineno,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"setting": "SECURE_SSL_REDIRECT"},
                        )
                elif (
                    isinstance(tgt, ast.Name)
                    and tgt.id == "SECURE_HSTS_SECONDS"
                    and isinstance(val_eval, int)
                    and not isinstance(val_eval, bool)
                    and val_eval >= 15_552_000
                ):
                    key = ("django_hsts", lineno)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        collector.add(
                            domain="iac_encryption_infra",
                            prefix="TLS",
                            control_tags=["encryption_in_transit", "tls_enforced", "hsts_header"],
                            summary=f"Django HSTS enabled (`SECURE_HSTS_SECONDS = {val_eval}`).",
                            signal="positive",
                            file_path=rel_path,
                            line_start=lineno,
                            line_end=end_lineno,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"setting": "SECURE_HSTS_SECONDS", "seconds": val_eval},
                        )

        # 1f. pydantic-settings BaseSettings subclasses (R5-21, R6-16) & Django PermissionRequiredMixin CBVs (R6-20)
        elif isinstance(node, ast.ClassDef):
            for base_node in node.bases:
                base_full = _get_call_name(base_node)
                base_short = base_full.rsplit(".", 1)[-1]
                if base_short.lower() == "permissionrequiredmixin":
                    base_res = _resolve_alias(base_full, alias_map)
                    is_auth_lib = _is_authz_lib_symbol(base_res)
                    key = ("rbac", lineno)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        collector.add(
                            domain="auth_access_control",
                            prefix="IAM",
                            control_tags=["rbac_enforced"],
                            summary=f"Role-Based Access Control (RBAC) mixin `{base_full}` applied on class `{node.name}`.",
                            signal="positive",
                            file_path=rel_path,
                            line_start=lineno,
                            line_end=lineno,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"rbac_call": base_full, "rbac_short": base_short, "rbac_auth_lib": is_auth_lib},
                        )
            base_names = {_get_call_name(b).rsplit(".", 1)[-1] for b in node.bases}
            if "BaseSettings" in base_names and (
                "pydantic_settings" in imported_modules or "pydantic" in imported_modules
            ):
                for cls_stmt in node.body:
                    if isinstance(cls_stmt, ast.AnnAssign) and isinstance(cls_stmt.target, ast.Name):
                        fname_var = cls_stmt.target.id
                        if _is_secret_env_var_name(fname_var):
                            stmt_ln = getattr(cls_stmt, "lineno", lineno)
                            if cls_stmt.value is None:
                                counters["env_secret_reads"] += 1
                                if env_secret_locations is not None:
                                    env_secret_locations.append(
                                        (rel_path, stmt_ln, fname_var, file_sha256, lines)
                                    )
                            else:
                                # R6-16: Check Field(default=...) or literal default on BaseSettings secret field
                                field_default_node: ast.AST | None = cls_stmt.value
                                is_required_field = False
                                if isinstance(cls_stmt.value, ast.Call):
                                    fc_short = _get_call_name(cls_stmt.value.func).rsplit(".", 1)[-1]
                                    if fc_short == "Field":
                                        f_kws = {k.arg: k.value for k in cls_stmt.value.keywords if k.arg}
                                        field_default_node = cls_stmt.value.args[0] if cls_stmt.value.args else f_kws.get("default")
                                        if field_default_node is None or (
                                            isinstance(field_default_node, ast.Constant) and field_default_node.value is Ellipsis
                                        ):
                                            is_required_field = True
                                if is_required_field:
                                    counters["env_secret_reads"] += 1
                                    if env_secret_locations is not None:
                                        env_secret_locations.append(
                                            (rel_path, stmt_ln, fname_var, file_sha256, lines)
                                        )
                                elif field_default_node is not None:
                                    fdef_val = _eval_py_const(field_default_node, const_map)
                                    if isinstance(fdef_val, str) and fdef_val.strip() != "":
                                        key = ("env_fallback", stmt_ln, fname_var)
                                        if key not in seen_keys:
                                            seen_keys.add(key)
                                            collector.add(
                                                domain="iac_encryption_infra",
                                                prefix="SEC",
                                                control_tags=["env_secret_literal_fallback"],
                                                summary=f"Secret settings field `{fname_var}` includes a non-empty literal default value.",
                                                signal="warning",
                                                file_path=rel_path,
                                                line_start=stmt_ln,
                                                line_end=getattr(cls_stmt, "end_lineno", stmt_ln) or stmt_ln,
                                                file_sha256=file_sha256,
                                                lines=lines,
                                                metadata={"env_var": fname_var},
                                                explicit_secrets=[fdef_val],
                                            )

        # 2. Analyze Function Definitions (RBAC decorators, @mcp.tool / @mcp.tool(...) decorators; R5-1)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            has_mcp_py_import = "mcp" in imported_modules or "fastmcp" in imported_modules
            for dec in node.decorator_list:
                is_bare_tool_dec = (
                    isinstance(dec, ast.Attribute)
                    and dec.attr == "tool"
                    and (has_mcp_py_import or any(tok in _get_call_name(dec.value).lower() for tok in ("mcp", "server", "fastmcp")))
                )
                is_call_tool_dec = isinstance(dec, ast.Call) and id(dec) in tool_decorator_call_ids
                if is_bare_tool_dec or is_call_tool_dec:
                    dec_line = getattr(dec, "lineno", lineno)
                    dec_end = getattr(dec, "end_lineno", dec_line) or dec_line
                    dec_kws = {k.arg: k.value for k in dec.keywords if k.arg} if isinstance(dec, ast.Call) else {}
                    dec_call_name = _get_call_name(dec.func) if isinstance(dec, ast.Call) else _get_call_name(dec)

                    dec_has_kw_unpack = isinstance(dec, ast.Call) and any(k.arg is None for k in dec.keywords)
                    ro_dn = dec_kws.get("readOnlyHint") if "readOnlyHint" in dec_kws else dec_kws.get("read_only_hint")
                    destr_dn = dec_kws.get("destructiveHint") if "destructiveHint" in dec_kws else dec_kws.get("destructive_hint")
                    ro = _literal_bool(ro_dn)
                    destr = _literal_bool(destr_dn)
                    if _is_non_none_non_bool_ast(ro_dn) or _is_non_none_non_bool_ast(destr_dn):
                        ro, destr, ann_state = None, None, "unresolved"
                    elif ro is not None or destr is not None:
                        ann_state = "declared"
                    else:
                        ro, destr, ann_state = _extract_py_tool_annotations(
                            dec_kws.get("annotations"), py_tool_ann_vars, py_tool_ann_helpers
                        )
                        if ann_state == "missing" and dec_has_kw_unpack:
                            ann_state = "unresolved"

                    no_params = False
                    if "inputSchema" in dec_kws or "input_schema" in dec_kws:
                        schema_node = dec_kws.get("inputSchema") if "inputSchema" in dec_kws else dec_kws.get("input_schema")
                        has_schema, schema_state = _resolve_py_schema_node(schema_node, py_schema_vars, py_func_defs)
                    else:
                        has_schema, schema_state, no_params = _infer_py_decorated_tool_schema(node)

                    tags = ["mcp_tool_defined"]
                    if schema_state == "declared":
                        tags.append("mcp_input_schema")
                    elif schema_state == "unresolved":
                        tags.append("mcp_input_schema_unresolved")
                    if ann_state == "declared":
                        tags.append("mcp_tool_annotations")
                    elif ann_state == "unresolved":
                        tags.append("mcp_tool_annotations_unresolved")
                    if ro is True:
                        tags.append("mcp_readonly_boundary")
                    if destr is False:
                        tags.append("mcp_non_destructive_declared")
                    elif destr is True:
                        tags.append("mcp_destructive_tool_declared")

                    tool_name = (
                        _literal_str(dec_kws.get("name"))
                        or (_literal_str(dec.args[0]) if isinstance(dec, ast.Call) and dec.args else None)
                        or node.name
                    )
                    no_param_note = ", no parameters" if no_params else ""
                    key = ("mcp_call", dec_line)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        collector.add(
                            domain="mcp_agent_tools",
                            prefix="MCP",
                            control_tags=tags,
                            summary=(
                                f"MCP tool `{tool_name}` via `@{dec_call_name}` "
                                f"(readOnlyHint={ro}, destructiveHint={destr}, inputSchema={has_schema}{no_param_note})."
                            ),
                            signal="positive" if destr is not True else "warning",
                            file_path=rel_path,
                            line_start=dec_line,
                            line_end=max(dec_end, lineno),
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={
                                "tool_name": tool_name,
                                "readOnlyHint": ro,
                                "destructiveHint": destr,
                                "has_input_schema": has_schema,
                                "schema_state": schema_state,
                                "annotations_state": ann_state,
                                "no_parameters": no_params,
                            },
                        )
                if isinstance(dec, (ast.Name, ast.Attribute)):
                    dec_name = _get_call_name(dec)
                    dec_short = dec_name.rsplit(".", 1)[-1]
                    if _is_rbac_guard_name(dec_short):
                        dec_resolved = _resolve_alias(dec_name, alias_map)
                        is_auth_lib = _is_authz_lib_symbol(dec_resolved)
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

        # 3. Analyze Dict literals for MCP tool schemas / annotations (R6-14, R7-1, R7-5)
        elif isinstance(node, ast.Dict) and id(node) not in consumed_mcp_dict_ids:
            dict_keys = {_literal_str(k) for k in node.keys if _literal_str(k)}
            if {"readOnlyHint", "destructiveHint"} & dict_keys or "inputSchema" in dict_keys:
                # R7-5: Mark nested dicts (e.g. `annotations`, `inputSchema`) as consumed so they are not double-counted
                for sub_d in ast.walk(node):
                    if sub_d is not node and isinstance(sub_d, ast.Dict):
                        consumed_mcp_dict_ids.add(id(sub_d))

                # R7-1: Dict literal inside comprehension or loop has dynamically determined count
                dict_in_loop_or_comp = False
                cur_anc = parent_map.get(id(node))
                while cur_anc is not None:
                    if isinstance(cur_anc, (ast.For, ast.AsyncFor, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                        dict_in_loop_or_comp = True
                        break
                    cur_anc = parent_map.get(id(cur_anc))

                kv = {_literal_str(k): v for k, v in zip(node.keys, node.values) if _literal_str(k)}
                dict_has_unpack = any(k is None for k in node.keys)
                ro_kn = kv.get("readOnlyHint")
                destr_kn = kv.get("destructiveHint")
                ro = _literal_bool(ro_kn)
                destr = _literal_bool(destr_kn)
                if _is_non_none_non_bool_ast(ro_kn) or _is_non_none_non_bool_ast(destr_kn):
                    ro, destr, ann_state = None, None, "unresolved"
                elif ro is not None or destr is not None:
                    ann_state = "declared"
                elif "annotations" in kv:
                    ro, destr, ann_state = _extract_py_tool_annotations(
                        kv.get("annotations"), py_tool_ann_vars, py_tool_ann_helpers
                    )
                elif dict_has_unpack:
                    ann_state = "unresolved"
                else:
                    ann_state = "missing"

                schema_node = kv.get("inputSchema")
                if schema_node is None and dict_has_unpack:
                    has_schema, schema_state = False, "unresolved"
                else:
                    has_schema, schema_state = _resolve_py_schema_node(schema_node, py_schema_vars, py_func_defs)

                tags = ["mcp_tool_defined"]
                if dict_in_loop_or_comp:
                    tags.append("mcp_tool_count_unresolved")
                if schema_state == "declared":
                    tags.append("mcp_input_schema")
                elif schema_state == "unresolved":
                    tags.append("mcp_input_schema_unresolved")
                if ann_state == "declared":
                    tags.append("mcp_tool_annotations")
                elif ann_state == "unresolved":
                    tags.append("mcp_tool_annotations_unresolved")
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
                            f"(inputSchema={schema_state}, readOnlyHint={ro}, destructiveHint={destr}, annotations={ann_state})."
                        ),
                        signal="warning" if (destr is True or dict_in_loop_or_comp) else "positive",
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
                            "schema_state": schema_state,
                            "annotations_state": ann_state,
                            "unresolved_count": dict_in_loop_or_comp,
                        },
                    )

    # Check HSTS header ONLY on header-setting statements with literal max-age >= 1 (S-2)
    def _is_hsts_key(n: ast.AST | None) -> bool:
        val = _eval_py_const(n, const_map)
        return isinstance(val, str) and val.strip().lower() == "strict-transport-security"

    def _is_valid_hsts_value(n: ast.AST | None) -> bool:
        val = _eval_py_const(n, const_map)
        return isinstance(val, str) and _is_valid_hsts_max_age(val)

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
            summary="HTTP Strict-Transport-Security (HSTS) header configured with max-age >= 180 days.",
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

    # Detect direct commercial LLM HTTP endpoint string literals & sslmode=disable in non-docstring constants (B-3 & R5-5)
    seen_llm_hosts: set[tuple[str, int]] = set()
    for node in nodes_ordered:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            parent = parent_map.get(id(node))
            if isinstance(parent, ast.Expr):
                continue
            if re.search(r"(?i)\bsslmode\s*=\s*['\"]?disable['\"]?\b", node.value):
                s_ln = getattr(node, "lineno", 1)
                key = ("tls_disabled", s_ln)
                if key not in seen_keys:
                    seen_keys.add(key)
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="TLS",
                        control_tags=["transit_encryption_disabled"],
                        summary="Connection string disables TLS via `sslmode=disable`.",
                        signal="risk",
                        file_path=rel_path,
                        line_start=s_ln,
                        line_end=s_ln,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"sslmode": "disable"},
                    )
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
    env_secret_locations: list[tuple[str, int, str, str, list[str]]] | None = None,
    client_exposed_env_locations: list[tuple[str, int, str, str, list[str]]] | None = None,
) -> dict[str, int]:
    """Deterministic TypeScript/JavaScript static analyzer for MCP tools, LLM SDKs, and RCE primitives."""
    counters = {
        "dangerous_exec": 0,
        "env_secret_reads": 0,
        "client_exposed_env_reads": 0,
        "exec_incomplete": 0,
    }
    seen_keys: set[tuple[Any, ...]] = set()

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

    # 1. Count process.env secret lookups on comment- and string-stripped code (S-3 & R6-16), and detect literal fallbacks
    code_no_comments_no_strings = _mask_js_comments_and_strings(content, mask_strings=True)
    code_no_comments = _mask_js_comments_and_strings(content, mask_strings=False)
    js_bindings = _extract_js_const_bindings(code_no_comments)
    js_imported_names = _extract_js_imported_identifiers(code_no_comments)

    # R7-4, R8-22, R8-34, R9-28: Single O(N) pass over fully masked text for matching `()`, `[]`, `{}` AND strict `\n` line lookup table
    _n_nc = len(code_no_comments)
    line_start_offsets = _line_start_offsets_strict(code_no_comments)

    def _js_line_no(offset: int) -> int:
        return bisect_right(line_start_offsets, offset) if line_start_offsets else 1

    paren_match: dict[int, int] = {}
    bracket_match: dict[int, int] = {}
    brace_match: dict[int, int] = {}
    _p_stk: list[int] = []
    _b_stk: list[int] = []
    _c_stk: list[int] = []
    for _i_m, _ch in enumerate(code_no_comments_no_strings):
        if _ch == "(":
            _p_stk.append(_i_m)
        elif _ch == ")" and _p_stk:
            paren_match[_p_stk.pop()] = _i_m
        elif _ch == "[":
            _b_stk.append(_i_m)
        elif _ch == "]" and _b_stk:
            bracket_match[_b_stk.pop()] = _i_m
        elif _ch == "{":
            _c_stk.append(_i_m)
        elif _ch == "}" and _c_stk:
            brace_match[_c_stk.pop()] = _i_m

    # R6-16, R8-20, R9-14, R10-16, R10-17, R10-18: Value-propagating JS/TS `||` / `??` chain walker + bound secret env names
    _js_env_direct_re = re.compile(
        r"""\b(?:(?:process|import\.meta|Bun)\.env(?:\.([A-Za-z_][A-Za-z0-9_]*)|\[\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\])|Deno\.env\.get\(\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\))"""
    )
    _js_any_method_open_re = re.compile(r"(?:\?\.|\.)[A-Za-z_$][A-Za-z0-9_$]*[ \t]*\(")
    _js_as_cast_re = re.compile(
        r"as[ \t]+[A-Za-z_$][A-Za-z0-9_$.<>\[\]]*(?:[ \t]*\|(?![|=])[ \t]*[A-Za-z_$][A-Za-z0-9_$.<>\[\]]*){0,3}"
    )
    _js_fb_op_re = re.compile(r"\|\|=|\?\?=|\|\||\?\?")
    _js_cmp_op_re = re.compile(r"(?:===|!==|==|!=|<=|>=|<|>|\bin\b|\binstanceof\b)")
    _js_ident_re = re.compile(r"([A-Za-z_$][\w$]*)\b")
    _js_grouping_kw = frozenset({"return", "typeof", "await", "void", "throw", "case", "in", "of", "yield", "else"})
    _paren_open_for_close_cache: dict[int, int] | None = None
    js_schema_cache: dict[tuple[str, int], tuple[bool, str]] = {}

    def _get_paren_open_for_close() -> dict[int, int]:
        nonlocal _paren_open_for_close_cache
        if _paren_open_for_close_cache is None:
            _paren_open_for_close_cache = {v: k for k, v in paren_match.items()}
        return _paren_open_for_close_cache

    def _js_is_grouping_or_string_open_paren(open_pos: int) -> bool:
        j = open_pos - 1
        while j >= 0 and code_no_comments_no_strings[j] in " \t\r\n":
            j -= 1
        if j < 0:
            return True
        ch = code_no_comments_no_strings[j]
        if not (ch.isalnum() or ch in "_$)]"):
            return True
        if ch in ")]":
            return False
        k = j
        while k > 0 and (code_no_comments_no_strings[k - 1].isalnum() or code_no_comments_no_strings[k - 1] in "_$"):
            k -= 1
        ident = code_no_comments_no_strings[k : j + 1]
        # Reject method calls like `foo.String(`
        p_before = k - 1
        while p_before >= 0 and code_no_comments_no_strings[p_before] in " \t\r\n":
            p_before -= 1
        if p_before >= 0 and code_no_comments_no_strings[p_before] == ".":
            return False
        return ident == "String" or ident in _js_grouping_kw

    def _js_skip_safe_postfixes(pos: int) -> int:
        for _ in range(16):
            # Allow spaces/tabs before `!` or `as`, and spaces/tabs/newlines before `.` / `?.` / `)`
            p_ws = pos
            while p_ws < _n_nc and code_no_comments[p_ws] in " \t":
                p_ws += 1
            if p_ws < _n_nc and code_no_comments[p_ws] == "!" and (p_ws + 1 >= _n_nc or code_no_comments[p_ws + 1] != "="):
                pos = p_ws + 1
                continue
            m_as = _js_as_cast_re.match(code_no_comments, p_ws)
            if m_as and (p_ws > pos or (pos > 0 and code_no_comments[pos - 1] in " \t)]")):
                pos = m_as.end()
                continue
            p_any = pos
            while p_any < _n_nc and code_no_comments[p_any] in " \t\r\n":
                p_any += 1
            # R11-7: Follow ANY method called on the receiver (`expr?.replace(...)`, `expr.slice(...)`, etc.) in O(1) via paren_match
            m_meth = _js_any_method_open_re.match(code_no_comments_no_strings, p_any)
            if m_meth:
                open_m = m_meth.end() - 1
                close_m = paren_match.get(open_m)
                if close_m is not None:
                    pos = close_m + 1
                    continue
            if p_any < _n_nc and code_no_comments_no_strings[p_any] == ")":
                open_p = _get_paren_open_for_close().get(p_any)
                if open_p is not None and _js_is_grouping_or_string_open_paren(open_p):
                    pos = p_any + 1
                    continue
            break
        return pos

    def _js_template_static_part(tpl_body: str) -> str:
        """R11-7: Return static text outside `${...}` interpolations in a JS template literal."""
        out_parts: list[str] = []
        i_t = 0
        n_t = len(tpl_body)
        while i_t < n_t:
            if tpl_body[i_t : i_t + 2] == "${":
                depth_t = 1
                i_t += 2
                while i_t < n_t and depth_t > 0:
                    ct = tpl_body[i_t]
                    if ct == "\\" and i_t + 1 < n_t:
                        i_t += 2
                        continue
                    if ct == "{":
                        depth_t += 1
                    elif ct == "}":
                        depth_t -= 1
                    i_t += 1
                continue
            out_parts.append(tpl_body[i_t])
            i_t += 1
        return "".join(out_parts)

    def _js_is_followed_by_cmp(pos_after: int) -> bool:
        """R11-9: True if `pos_after` (ignoring horizontal whitespace) is immediately followed by a JS comparison operator."""
        p_c = pos_after
        while p_c < _n_nc and code_no_comments[p_c] in " \t":
            p_c += 1
        return bool(p_c < _n_nc and _js_cmp_op_re.match(code_no_comments_no_strings, p_c))

    def _js_scan_fallback_operand(pos: int) -> tuple[str | None, int, list[int], bool]:
        """Scan one operand after `||`/`??`. Returns (nonempty_lit_or_None, end_pos, extra_lines, stop_chain)."""
        while pos < _n_nc and code_no_comments[pos] in " \t\r\n":
            pos += 1
        if pos >= _n_nc:
            return None, pos, [], True
        ch0 = code_no_comments[pos]
        # 1. String or template literal operand (R11-7: allow `+ ...`, `.method(...)`, and template literals with static text)
        if ch0 in ('"', "'", "`"):
            q = ch0
            i = pos + 1
            while i < _n_nc:
                c = code_no_comments[i]
                if c == "\\" and i + 1 < _n_nc:
                    i += 2
                    continue
                if c == q:
                    break
                if q != "`" and c == "\n":
                    return None, i, [], True
                i += 1
            if i >= _n_nc or code_no_comments[i] != q:
                return None, _n_nc, [], True
            lit_body = code_no_comments[pos + 1 : i]
            end_lit = i + 1
            # R11-9: Reject comparison operands like `'test' === process.env.NODE_ENV`
            if _js_is_followed_by_cmp(end_lit):
                return None, end_lit, [], True
            effective_lit = _js_template_static_part(lit_body) if q == "`" else lit_body
            if effective_lit.strip() != "":
                return effective_lit, end_lit, [], False
            return None, end_lit, [], False
        # 2. Check standalone identifier bound to a non-empty string literal constant
        m_id = _js_ident_re.match(code_no_comments, pos)
        if m_id:
            ident_end = m_id.end()
            # R11-9: Reject comparison operands like `provider !== 'openai'` or `mode === 'test'`
            if _js_is_followed_by_cmp(ident_end):
                return None, ident_end, [], True
            nxt = ident_end
            while nxt < _n_nc and code_no_comments[nxt] in " \t":
                nxt += 1
            if nxt >= _n_nc or code_no_comments[nxt] not in ".([?+-" or code_no_comments[nxt : nxt + 2] in ("??",):
                rhs_id = m_id.group(1)
                ln_tmp = _js_line_no(pos)
                entries_fb = js_bindings.get(rhs_id)
                if entries_fb:
                    chosen_fb_ln, resolved_rhs = entries_fb[0]
                    for ln_b, rhs_b in entries_fb:
                        if ln_b <= ln_tmp:
                            chosen_fb_ln, resolved_rhs = ln_b, rhs_b
                    rm = re.fullmatch(r"""["'`]([\s\S]*)["'`]""", _strip_js_ts_casts(resolved_rhs))
                    if rm and rm.group(1).strip() != "":
                        return rm.group(1), ident_end, [chosen_fb_ln], False
        # 3. General intermediate operand (e.g. `process.env.APP_SECRET`, `config.secret`, `(x ?? "").trim()`): skip to next `||`/`??` or terminator
        i = pos
        while i < _n_nc:
            c = code_no_comments_no_strings[i]
            if c == "(":
                cl = paren_match.get(i)
                if cl is None:
                    return None, _n_nc, [], True
                i = cl + 1
                continue
            if c == "[":
                cl = bracket_match.get(i)
                if cl is None:
                    return None, _n_nc, [], True
                i = cl + 1
                continue
            if c == "{":
                cl = brace_match.get(i)
                if cl is None:
                    return None, _n_nc, [], True
                i = cl + 1
                continue
            if c in "),;]}":
                return None, i, [], False
            if code_no_comments_no_strings[i : i + 2] in ("||", "??"):
                return None, i, [], False
            if code_no_comments_no_strings[i : i + 2] == "&&":
                return None, i, [], True
            # R11-9: Comparison operator inside an operand stops the fallback chain
            if _js_cmp_op_re.match(code_no_comments_no_strings, i):
                return None, i, [], True
            if c == "?" and code_no_comments_no_strings[i : i + 2] not in ("?.", "??"):
                return None, i, [], True
            if c == "\n":
                # Peek ahead past whitespace: keep going only if member continuation (`.`/`?.`)
                pk = i + 1
                while pk < _n_nc and code_no_comments[pk] in " \t\r\n":
                    pk += 1
                if pk < _n_nc and (code_no_comments_no_strings[pk] == "." or code_no_comments_no_strings[pk : pk + 2] == "?."):
                    i = pk
                    continue
                return None, i, [], False
            i += 1
        return None, i, [], True

    def _js_walk_fallback_chain(start_pos: int, end_pos: int) -> tuple[str | None, int, list[int]]:
        """Walk safe postfixes and chained `||`/`??` operators from `end_pos` to find a non-empty literal fallback."""
        pos = end_pos
        for _ in range(32):
            pos = _js_skip_safe_postfixes(pos)
            p_op = pos
            while p_op < _n_nc and code_no_comments[p_op] in " \t\r\n":
                p_op += 1
            m_op = _js_fb_op_re.match(code_no_comments_no_strings, p_op)
            if not m_op:
                return None, pos, []
            lit_val, next_pos, ext_lns, stop_chain = _js_scan_fallback_operand(m_op.end())
            if lit_val is not None:
                return lit_val, next_pos, ext_lns
            if stop_chain or next_pos <= pos:
                return None, next_pos, []
            pos = next_pos
        return None, pos, []

    def _js_rhs_secret_env_var(rhs_expr: str) -> str:
        """R10-18: Return secret env var name if `rhs_expr` directly propagates a secret env lookup without arbitrary calls."""
        if ".env" not in rhs_expr:
            return ""
        s = _strip_js_ts_casts(rhs_expr).strip()
        # Strip outer `String(...)` wrapper
        if s.startswith("String(") and s.endswith(")"):
            s = _strip_js_ts_casts(s[len("String(") : -1]).strip()
        # Strip trailing safe postfixes (`!`, `.trim()`, `as Type`)
        for _ in range(6):
            s2 = re.sub(r"(?:\s*!|\s*(?:\?\.|\.)(?:trim|trimStart|trimEnd|toLowerCase|toUpperCase|toString)[ \t]*\([ \t]*\))$", "", s).strip()
            s2 = _strip_js_ts_casts(s2).strip()
            if s2 == s:
                break
            s = s2
        m = _js_env_direct_re.fullmatch(s)
        if m:
            ev = m.group(1) or m.group(2) or m.group(3) or ""
            if ev and _is_secret_env_var_name(ev):
                return ev
        return ""

    def _js_is_preceded_by_bang(offset: int) -> bool:
        j = offset - 1
        while j >= 0 and code_no_comments_no_strings[j] in " \t":
            j -= 1
        return j >= 0 and code_no_comments_no_strings[j] == "!" and (j == 0 or code_no_comments_no_strings[j - 1] != "!")

    _js_decl_counts_cache: Counter[str] | None = None

    def _get_js_name_decl_counts() -> Counter[str]:
        """R11-9 & R11-25: Single-pass file-wide counter of JS/TS declarations (const/let/var, destructuring, fn/arrow params, catch, import)."""
        nonlocal _js_decl_counts_cache
        if _js_decl_counts_cache is not None:
            return _js_decl_counts_cache
        counts: Counter[str] = Counter()
        # 1. Plain `const`/`let`/`var` declaration (not destructuring)
        for m_d in re.finditer(r"\b(?:const|let|var)[ \t]+([A-Za-z_$][\w$]*)\b", code_no_comments_no_strings):
            counts[m_d.group(1)] += 1
        # 2. Destructured `const { ... }` / `const [ ... ]`
        for dm in re.finditer(r"\b(?:const|let|var)[ \t]+([{\[])", code_no_comments_no_strings):
            op = dm.start(1)
            cl = brace_match.get(op) if dm.group(1) == "{" else bracket_match.get(op)
            if cl is None:
                continue
            seg = code_no_comments_no_strings[op + 1 : cl]
            for part in seg.split(","):
                p_s = part.strip()
                if not p_s:
                    continue
                p_s = p_s.split("=", 1)[0].strip()
                if ":" in p_s:
                    p_s = p_s.rsplit(":", 1)[1].strip()
                p_s = p_s.lstrip(".").strip()
                if p_s and re.fullmatch(r"[A-Za-z_$][\w$]*", p_s):
                    counts[p_s] += 1
        # 3. Function & arrow parameter lists: `function f(params)`, `(params) =>`, `param =>`, `catch (param)`
        for pm in re.finditer(r"\bfunction\b[ \t]*[A-Za-z_$]?[\w$]*[ \t]*(?:<[^>\n]*>)?[ \t]*\(", code_no_comments_no_strings):
            op = pm.end() - 1
            cl = paren_match.get(op)
            if cl is None:
                continue
            p_seg = code_no_comments_no_strings[op + 1 : cl]
            for p_item in p_seg.split(","):
                p_clean = re.sub(r"^\.{3}", "", p_item.strip())
                m_pn = re.match(r"([A-Za-z_$][\w$]*)", p_clean)
                if m_pn:
                    counts[m_pn.group(1)] += 1
        for am in re.finditer(r"\)[ \t]*(?::[^=>\n]{1,80})?=>", code_no_comments_no_strings):
            op = _get_paren_open_for_close().get(am.start())
            if op is None:
                continue
            p_seg = code_no_comments_no_strings[op + 1 : am.start()]
            for p_item in p_seg.split(","):
                p_clean = re.sub(r"^\.{3}", "", p_item.strip())
                m_pn = re.match(r"([A-Za-z_$][\w$]*)", p_clean)
                if m_pn:
                    counts[m_pn.group(1)] += 1
        for bm_a in re.finditer(r"(?<![.\w$])([A-Za-z_$][\w$]*)[ \t]*=>", code_no_comments_no_strings):
            counts[bm_a.group(1)] += 1
        for cm in re.finditer(r"\bcatch[ \t]*\([ \t]*([A-Za-z_$][\w$]*)\b", code_no_comments_no_strings):
            counts[cm.group(1)] += 1
        for imp_nm in js_imported_names:
            counts[imp_nm] += 1
        _js_decl_counts_cache = counts
        return counts

    def _in_sorted_spans(starts: list[int], ends: list[int], pos: int) -> bool:
        idx = bisect_right(starts, pos) - 1
        return idx >= 0 and pos < ends[idx]

    fb_env_offsets: set[int] = set()
    fb_a_starts: list[int] = []
    fb_a_ends: list[int] = []
    fb_b_starts: list[int] = []
    fb_b_ends: list[int] = []
    has_js_env_ref = ".env" in code_no_comments

    # Step 1a: Direct `process.env.SECRET` / `import.meta.env.SECRET` / `Bun.env.SECRET` / `Deno.env.get("SECRET")` chains
    for env_m in (_js_env_direct_re.finditer(code_no_comments) if has_js_env_ref else ()):
        env_var = env_m.group(1) or env_m.group(2) or env_m.group(3) or ""
        if not (env_var and _is_secret_env_var_name(env_var)):
            continue
        if _js_is_preceded_by_bang(env_m.start()):
            continue
        if _in_sorted_spans(fb_a_starts, fb_a_ends, env_m.start()):
            fb_env_offsets.add(env_m.start())
            continue
        lit_val, hit_end, extra_fb_lines = _js_walk_fallback_chain(env_m.start(), env_m.end())
        if lit_val is not None and lit_val.strip() != "":
            fb_env_offsets.add(env_m.start())
            fb_a_starts.append(env_m.start())
            fb_a_ends.append(hit_end)
            ln_no = _js_line_no(env_m.start())
            ln_end = _js_line_no(max(env_m.start(), hit_end - 1))
            key = ("env_fallback", ln_no, env_var)
            if key not in seen_keys:
                seen_keys.add(key)
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="SEC",
                    control_tags=["env_secret_literal_fallback"],
                    summary=f"Secret environment lookup `{env_var}` includes a non-empty literal default.",
                    signal="warning",
                    file_path=rel_path,
                    line_start=ln_no,
                    line_end=ln_end,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"env_var": env_var, "language": "ts_js"},
                    explicit_secrets=[lit_val],
                    extra_secret_lines=extra_fb_lines or None,
                )

    # Step 1b (R10-18, R11-9, R11-25): Same-file variables bound to a secret env lookup, ONLY when declared exactly once in the file
    js_env_var_bindings: dict[str, list[tuple[int, str]]] = {}
    if has_js_env_ref:
        decl_counts: Counter[str] | None = None
        for b_name, b_entries in js_bindings.items():
            mapped = [(ln_b, _js_rhs_secret_env_var(rhs_b)) for ln_b, rhs_b in b_entries]
            if any(ev for _, ev in mapped):
                if decl_counts is None:
                    decl_counts = _get_js_name_decl_counts()
                if decl_counts.get(b_name, 0) == 1:
                    js_env_var_bindings[b_name] = mapped
    if js_env_var_bindings:
        for bm in re.finditer(r"(?<![.\w$])([A-Za-z_$][\w$]*)(?![\w$])", code_no_comments_no_strings):
            b_ident = bm.group(1)
            if b_ident not in js_env_var_bindings:
                continue
            if _in_sorted_spans(fb_a_starts, fb_a_ends, bm.start()) or _in_sorted_spans(fb_b_starts, fb_b_ends, bm.start()):
                continue
            if _js_is_preceded_by_bang(bm.start()):
                continue
            # Skip property keys (`secret:`) and declarations (`const secret =`)
            p_after = bm.end()
            while p_after < _n_nc and code_no_comments[p_after] in " \t":
                p_after += 1
            if p_after < _n_nc and code_no_comments[p_after] in ":=":
                if code_no_comments[p_after : p_after + 2] not in ("||", "??"):
                    continue
            b_ln = _js_line_no(bm.start())
            b_entries = js_env_var_bindings[b_ident]
            active_ev = ""
            for ln_b, ev_b in b_entries:
                if ln_b < b_ln:
                    active_ev = ev_b
                else:
                    break
            if not active_ev:
                continue
            lit_val, hit_end, extra_fb_lines = _js_walk_fallback_chain(bm.start(), bm.end())
            if lit_val is not None and lit_val.strip() != "":
                fb_b_starts.append(bm.start())
                fb_b_ends.append(hit_end)
                ln_end = _js_line_no(max(bm.start(), hit_end - 1))
                key = ("env_fallback", b_ln, active_ev)
                if key not in seen_keys:
                    seen_keys.add(key)
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="SEC",
                        control_tags=["env_secret_literal_fallback"],
                        summary=f"Secret environment lookup `{active_ev}` (via `{b_ident}`) includes a non-empty literal default.",
                        signal="warning",
                        file_path=rel_path,
                        line_start=b_ln,
                        line_end=ln_end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"env_var": active_ev, "language": "ts_js"},
                        explicit_secrets=[lit_val],
                        extra_secret_lines=extra_fb_lines or None,
                    )

    for m in re.finditer(r"\b(?:process|import\.meta|Bun)\.env\.([A-Za-z_][A-Za-z0-9_]*)\b", code_no_comments_no_strings):
        if m.start() in fb_env_offsets:
            continue
        env_var = m.group(1)
        if _is_secret_env_var_name(env_var):
            ln_no = _js_line_no(m.start())
            if _is_client_exposed_env_var_name(env_var):
                counters["client_exposed_env_reads"] += 1
                if client_exposed_env_locations is not None:
                    client_exposed_env_locations.append((rel_path, ln_no, env_var, file_sha256, lines))
            else:
                counters["env_secret_reads"] += 1
                if env_secret_locations is not None:
                    env_secret_locations.append((rel_path, ln_no, env_var, file_sha256, lines))
    for m in re.finditer(r"""\b(?:(?:process|import\.meta|Bun)\.env\[\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\]|Deno\.env\.get\(\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\))""", code_no_comments):
        if m.start() in fb_env_offsets:
            continue
        env_var = m.group(1) or m.group(2) or ""
        if env_var and _is_secret_env_var_name(env_var):
            ln_no = _js_line_no(m.start())
            if _is_client_exposed_env_var_name(env_var):
                counters["client_exposed_env_reads"] += 1
                if client_exposed_env_locations is not None:
                    client_exposed_env_locations.append((rel_path, ln_no, env_var, file_sha256, lines))
            else:
                counters["env_secret_reads"] += 1
                if env_secret_locations is not None:
                    env_secret_locations.append((rel_path, ln_no, env_var, file_sha256, lines))
    # R5-21 & R6-16: JS destructuring `const { OPENAI_API_KEY, JWT_SECRET = 'changeme' } = process.env`
    for dm in re.finditer(r"\b(?:const|let|var)[ \t]+\{([^}]{1,400})\}[ \t]*=[ \t]*process\.env\b", code_no_comments):
        d_ln = _js_line_no(dm.start())
        for part in dm.group(1).split(","):
            raw_p = part.strip()
            if not raw_p:
                continue
            has_eq = "=" in raw_p
            tok = raw_p.split("=", 1)[0].split(":", 1)[0].strip()
            if not (tok and _is_secret_env_var_name(tok)):
                continue
            if has_eq:
                def_expr = raw_p.split("=", 1)[1].strip()
                dm_lit = re.fullmatch(r"""["'`]([\s\S]*)["'`]""", def_expr)
                if dm_lit and dm_lit.group(1).strip() != "":
                    key = ("env_fallback", d_ln, tok)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        collector.add(
                            domain="iac_encryption_infra",
                            prefix="SEC",
                            control_tags=["env_secret_literal_fallback"],
                            summary=f"Secret environment destructuring `{tok}` includes a non-empty literal default.",
                            signal="warning",
                            file_path=rel_path,
                            line_start=d_ln,
                            line_end=d_ln,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"env_var": tok, "language": "ts_js"},
                            explicit_secrets=[dm_lit.group(1)],
                        )
                    continue
            if _is_client_exposed_env_var_name(tok):
                counters["client_exposed_env_reads"] += 1
                if client_exposed_env_locations is not None:
                    client_exposed_env_locations.append((rel_path, d_ln, tok, file_sha256, lines))
            else:
                counters["env_secret_reads"] += 1
                if env_secret_locations is not None:
                    env_secret_locations.append((rel_path, d_ln, tok, file_sha256, lines))

    # R5-24 & R6-13: Express `helmet()` security headers middleware (inspect hsts / strictTransportSecurity options)
    has_helmet_import = bool(
        re.search(r"""(?:import[ \t]+[^\n;]*from[ \t]+|require\(\s*)['"]helmet['"]""", code_no_comments)
    )
    if has_helmet_import:
        for hm in re.finditer(r"\.use\(\s*helmet\s*\(", code_no_comments):
            h_ln = _js_line_no(hm.start())
            paren_start = hm.end() - 1
            depth_h = 0
            in_sh: str | None = None
            h_end = paren_start
            k_h = paren_start
            n_c = len(code_no_comments)
            while k_h < min(n_c, paren_start + 4000):
                ch = code_no_comments[k_h]
                if in_sh:
                    if ch == "\\" and k_h + 1 < n_c:
                        k_h += 2
                        continue
                    if ch == in_sh:
                        in_sh = None
                else:
                    if ch in ("'", '"', "`"):
                        in_sh = ch
                    elif ch == "(":
                        depth_h += 1
                    elif ch == ")":
                        depth_h -= 1
                        if depth_h == 0:
                            h_end = k_h
                            break
                k_h += 1
            h_inner = code_no_comments[paren_start + 1 : h_end].strip()
            helmet_bad = False
            if h_inner:
                if not (h_inner.startswith("{") and h_inner.endswith("}")):
                    helmet_bad = True
                else:
                    for opt_k in ("hsts", "strictTransportSecurity"):
                        opt_v, had_unres_sp = _extract_js_prop_with_spreads(h_inner, opt_k, js_bindings, h_ln)
                        if opt_v is None and had_unres_sp:
                            helmet_bad = True
                        elif opt_v is not None:
                            ov_s = _strip_js_ts_casts(opt_v).strip()
                            if ov_s == "false" or ov_s in ("null", "0"):
                                helmet_bad = True
                            elif ov_s.startswith("{"):
                                ma = _extract_js_object_prop(ov_s, "maxAge")
                                if ma is not None:
                                    ma_s = _strip_js_ts_casts(ma).strip()
                                    if not re.fullmatch(r"\d+", ma_s) or int(ma_s) < 15_552_000:
                                        helmet_bad = True
                            elif ov_s != "true":
                                helmet_bad = True
            if helmet_bad:
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="TLS",
                    control_tags=["tls_middleware_disabled"],
                    summary="Express `helmet(...)` disables HSTS or uses non-literal HSTS options; confirm HSTS is enforced.",
                    signal="warning",
                    file_path=rel_path,
                    line_start=h_ln,
                    line_end=h_ln,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"middleware": "helmet", "language": "ts_js", "disabled_or_unresolved": True},
                )
            else:
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="TLS",
                    control_tags=["encryption_in_transit", "tls_enforced", "hsts_header"],
                    summary="Express `helmet()` middleware applied (sets HSTS and security headers).",
                    signal="positive",
                    file_path=rel_path,
                    line_start=h_ln,
                    line_end=h_ln,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"middleware": "helmet", "language": "ts_js"},
                )

    # Explicit TLS verification or transport-encryption disablement in JS/TS
    for tls_pat, tls_tag, tls_desc in (
        (
            re.compile(r"""(?:['"]rejectUnauthorized['"]|\brejectUnauthorized)\s*:\s*false\b|\brejectUnauthorized\s*=\s*false\b"""),
            "tls_verification_disabled",
            "Node TLS verification disabled via `rejectUnauthorized = false` / `rejectUnauthorized: false`.",
        ),
        (
            re.compile(r"""\bNODE_TLS_REJECT_UNAUTHORIZED(?:\s*['"]\s*\])?[ \t]{0,16}=[ \t]{0,16}['"]?0['"]?\b"""),
            "tls_verification_disabled",
            "Node TLS verification disabled via `NODE_TLS_REJECT_UNAUTHORIZED = \"0\"`.",
        ),
        (
            re.compile(r"""(?i)\bsslmode[ \t]{0,8}=[ \t]{0,8}['"]?disable['"]?\b"""),
            "transit_encryption_disabled",
            "Connection configuration disables TLS via `sslmode=disable`.",
        ),
    ):
        for tm in tls_pat.finditer(code_no_comments):
            t_ln = _js_line_no(tm.start())
            key = ("js_tls_disabled", t_ln)
            if key not in seen_keys:
                seen_keys.add(key)
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="TLS",
                    control_tags=[tls_tag],
                    summary=tls_desc,
                    signal="risk",
                    file_path=rel_path,
                    line_start=t_ln,
                    line_end=t_ln,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"language": "ts_js"},
                )

    # 2. Detect commercial & enterprise LLM SDK imports (A-2, R4-3, R5-16, R5-20, R6-23, R6-24, R7-31)
    js_comm_llm_imports: dict[str, list[int]] = {}
    js_ent_llm_imports: dict[str, list[int]] = {}
    js_google_genai_lines: list[int] = []
    js_ai_pkg_lines: list[int] = []
    for js_imp_m in re.finditer(
        r"""\bimport[ \t]+(?!(?:type\b))([\s\S]{1,400}?)[ \t]+from[ \t]+['"]([^'"]+)['"]""",
        code_no_comments,
    ):
        clause = js_imp_m.group(1).strip()
        if ";" in clause:
            continue
        pkg = js_imp_m.group(2).strip()
        pkg_base = "/".join(pkg.split("/")[:2]) if pkg.startswith("@") else pkg.split("/")[0]
        ln_no = _js_line_no(js_imp_m.start())
        if pkg_base in _ENTERPRISE_JS_LLM_PACKAGES:
            js_ent_llm_imports.setdefault(pkg_base, []).append(ln_no)
        elif pkg_base == "@google/genai":
            js_google_genai_lines.append(ln_no)
        elif pkg_base == "ai":
            js_ai_pkg_lines.append(ln_no)
        elif _is_commercial_js_llm_package(pkg_base, pkg):
            azure_only = False
            if pkg_base == "openai":
                brace_m = re.fullmatch(r"\{([^}]+)\}", clause, re.S)
                if brace_m:
                    runtime_names: set[str] = set()
                    for part in brace_m.group(1).split(","):
                        p = part.strip()
                        if not p:
                            continue
                        if re.match(r"^type\s+", p):
                            continue
                        orig_nm = p.split()[0]
                        if not _is_llm_non_client_symbol(orig_nm):
                            runtime_names.add(orig_nm)
                    azure_only = runtime_names <= {"AzureOpenAI"}
            if not azure_only:
                js_comm_llm_imports.setdefault(pkg_base, []).append(ln_no)
    for js_req_m in re.finditer(r"""(?:\brequire|\bimport)[ \t]*\(\s*['"]([^'"]+)['"]\s*\)""", code_no_comments):
        pkg = js_req_m.group(1).strip()
        pkg_base = "/".join(pkg.split("/")[:2]) if pkg.startswith("@") else pkg.split("/")[0]
        ln_no = _js_line_no(js_req_m.start())
        if pkg_base in _ENTERPRISE_JS_LLM_PACKAGES:
            js_ent_llm_imports.setdefault(pkg_base, []).append(ln_no)
        elif pkg_base == "@google/genai":
            js_google_genai_lines.append(ln_no)
        elif pkg_base == "ai":
            js_ai_pkg_lines.append(ln_no)
        elif _is_commercial_js_llm_package(pkg_base, pkg):
            js_comm_llm_imports.setdefault(pkg_base, []).append(ln_no)

    if js_google_genai_lines:
        if not re.search(r"\bnew\s+GoogleGenAI\s*\([^)]*\bvertexai\s*:\s*true\b", code_no_comments):
            js_comm_llm_imports.setdefault("@google/genai", []).extend(js_google_genai_lines)

    # R7-31 & R8-30: Vercel AI SDK (`ai`) passing a string-literal `model: '...'` ONLY inside AI SDK generation/embedding calls
    if js_ai_pkg_lines:
        for ai_call_m in re.finditer(
            r"\b(generateText|streamText|generateObject|streamObject|embed|embedMany)[ \t]*\(",
            code_no_comments_no_strings,
        ):
            fn_nm = ai_call_m.group(1)
            open_p = ai_call_m.end() - 1
            close_p = paren_match.get(open_p)
            end_p = close_p if close_p is not None else min(_n_nc, open_p + 2000)
            call_slice = code_no_comments[open_p + 1 : end_p]
            for ai_gw_m in re.finditer(r"""\bmodel[ \t]*:[ \t]*(['"`])([^'"`\n]+)\1""", call_slice):
                gw_ln = _js_line_no(open_p + 1 + ai_gw_m.start())
                key_gw = ("ai_sdk_string_model", gw_ln)
                if key_gw not in seen_keys:
                    seen_keys.add(key_gw)
                    collector.add(
                        domain="llm_ai_sdk",
                        prefix="LLM",
                        control_tags=["llm_sdk_detected", "llm_direct_commercial_client"],
                        summary=f"String model id passed to the AI SDK (`{fn_nm}()`).",
                        signal="info",
                        file_path=rel_path,
                        line_start=gw_ln,
                        line_end=gw_ln,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"provider": "ai_sdk_gateway", "language": "ts_js", "call": fn_nm},
                    )

    for pkg_base, imp_lines in js_ent_llm_imports.items():
        prov, prov_tag, label = _ENTERPRISE_JS_LLM_PACKAGES[pkg_base]
        first_ln = min(imp_lines)
        collector.add(
            domain="llm_ai_sdk",
            prefix="LLM",
            control_tags=["llm_sdk_detected", "enterprise_ai_endpoint", prov_tag],
            summary=f"Enterprise {label} package `{pkg_base}` imported in TypeScript/JS code.",
            signal="positive",
            file_path=rel_path,
            line_start=first_ln,
            line_end=first_ln,
            file_sha256=file_sha256,
            lines=lines,
            metadata={"provider": prov, "language": "ts_js", "import_based": True},
        )
    for pkg_base, imp_lines in js_comm_llm_imports.items():
        unique_lines = sorted(set(imp_lines))
        first_ln = unique_lines[0]
        line_cnt = len(unique_lines)
        cnt_note = f" ({line_cnt} import lines)" if line_cnt > 1 else ""
        collector.add(
            domain="llm_ai_sdk",
            prefix="LLM",
            control_tags=["llm_sdk_detected", "llm_direct_commercial_client"],
            summary=f"LLM SDK or LangChain/AI SDK-family package `{pkg_base}` imported in TypeScript/JS code{cnt_note}.",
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

    code_lines_no_str = [ln.rstrip("\r") for ln in code_no_comments_no_strings.split("\n")]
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
                elif provider == "google_genai" and re.search(r"\bvertexai\s*:\s*true\b", window):
                    tags = ["llm_sdk_detected", "enterprise_ai_endpoint", "google_vertex_ai"]
                    full_summary = "Google GenAI TypeScript/JS SDK initialized with Vertex AI enterprise routing (`vertexai: true`)."
                    actual_provider = "google_vertex_ai"
                elif provider in ("openai", "anthropic", "google_genai"):
                    tags.append("llm_direct_commercial_client")
                collector.add(
                    domain="llm_ai_sdk",
                    prefix="LLM",
                    control_tags=tags,
                    summary=full_summary,
                    signal="positive" if actual_provider in ("azure_openai", "aws_bedrock", "google_vertex_ai") else "info",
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
                prefix="EXEC",
                control_tags=["dangerous_execution", "exec_surface"],
                summary=danger_reason,
                signal="risk",
                file_path=rel_path,
                line_start=idx,
                line_end=idx,
                file_sha256=file_sha256,
                lines=lines,
                metadata={"language": "ts_js"},
            )

    # 3. Detect MCP tool registrations, tools: [...] arrays, and structured schema/annotation objects in TS/JS (A-1, R7-1, R7-4, R7-7, R8-22, R8-25, R8-26, R8-28, R8-31)
    mcp_runtime_pkgs = [
        m.group(1)
        for m in re.finditer(
            r"""\b(?:import[ \t]+(?!type\b)[^\n;]*from[ \t]+|require\(\s*)['"]((?:@modelcontextprotocol/[^'"]+|fastmcp))['"]""",
            code_no_comments,
        )
    ]
    has_runtime_mcp_import = bool(mcp_runtime_pkgs)
    has_mcp_import = has_runtime_mcp_import
    # R8-28: Detect files that import ONLY `@modelcontextprotocol/sdk/client/...` (MCP clients, not servers)
    is_mcp_client_only_file = bool(mcp_runtime_pkgs) and all("/sdk/client/" in p for p in mcp_runtime_pkgs)
    has_list_tools_schema = bool(re.search(r"\bListToolsRequestSchema\b", code_no_comments))

    # 3a. Parse `tools: [ ... ]`, `tools: IDENT`, `tools: <expr>`, and ES6 shorthand `{ tools }` (A-1, R5-14, R6-21, R7-1, R7-4)
    # `js_imported_names` already extracted above alongside `js_bindings`
    tools_array_found = False
    mcp_unresolved_emitted_in_file = False

    def _emit_js_mcp_count_unresolved(m_line: int, summary_msg: str) -> None:
        nonlocal mcp_unresolved_emitted_in_file
        mcp_unresolved_emitted_in_file = True
        key = ("ts_mcp_unresolved", m_line)
        if key not in seen_keys:
            seen_keys.add(key)
            collector.add(
                domain="mcp_agent_tools",
                prefix="MCP",
                control_tags=["mcp_tool_count_unresolved"],
                summary=summary_msg,
                signal="warning",
                file_path=rel_path,
                line_start=m_line,
                line_end=m_line,
                file_sha256=file_sha256,
                lines=lines,
                metadata={"language": "ts_js", "unresolved": True},
            )

    def _parse_js_tools_array_literal(arr_text: str, base_line: int) -> None:
        nonlocal tools_array_found
        # Split top-level elements inside `[ ... ]`
        depth_sq = 0
        depth_cur = 0
        depth_par = 0
        in_s: str | None = None
        elems_rel: list[tuple[int, int]] = []
        elem_start = 1
        k = 0
        n_a = len(arr_text)
        while k < n_a:
            ch = arr_text[k]
            if in_s:
                if ch == "\\" and k + 1 < n_a:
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
                    elems_rel.append((elem_start, k))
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
                elems_rel.append((elem_start, k))
                elem_start = k + 1
            k += 1

        non_empty = [(s, e, arr_text[s:e].strip()) for s, e in elems_rel if arr_text[s:e].strip()]
        if not non_empty:
            return
        tools_array_found = True
        for s_off, e_off, el_text in non_empty:
            el_line = base_line + arr_text[:s_off].count("\n")
            el_end_line = base_line + arr_text[:e_off].count("\n")
            el_clean = _strip_js_ts_casts(el_text)
            # R6-21: Resolve same-file `const SEARCH_TOOL [: Tool] = { ... }` identifiers inside `tools: [SEARCH_TOOL, ...]`
            if re.fullmatch(r"[A-Za-z_$][\w$]*", el_clean):
                resolved_el = _lookup_js_binding(js_bindings, el_clean, el_line)
                if resolved_el is not None:
                    resolved_el_clean = _strip_js_ts_casts(resolved_el)
                    if resolved_el_clean.startswith("{") and resolved_el_clean.endswith("}"):
                        el_clean = resolved_el_clean
            if not (el_clean.startswith("{") and el_clean.endswith("}")):
                key = ("ts_mcp_unresolved", el_line, el_text[:40])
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
            el_text = el_clean

            schema_prop, s_unres = _extract_js_prop_with_spreads(el_text, "inputSchema", js_bindings, el_line)
            if schema_prop is None and s_unres:
                has_schema, schema_state = False, "unresolved"
            else:
                has_schema, schema_state = _resolve_js_schema_prop(schema_prop, js_bindings, js_imported_names, el_line)
            ann_prop, a_unres = _extract_js_prop_with_spreads(el_text, "annotations", js_bindings, el_line)
            ro, destr, ann_state = _resolve_js_annotations_prop(
                ann_prop, el_text, js_bindings, el_line, had_unresolved_parent_spread=a_unres
            )
            nm_m = re.search(r"""\bname[ \t]{0,16}:[ \t]{0,16}['"]([^'"]+)['"]""", el_text)
            tool_name = nm_m.group(1) if nm_m else f"tool_line_{el_line}"

            tags = ["mcp_tool_defined"]
            if schema_state == "declared":
                tags.append("mcp_input_schema")
            elif schema_state == "unresolved":
                tags.append("mcp_input_schema_unresolved")
            if ann_state == "declared":
                tags.append("mcp_tool_annotations")
            elif ann_state == "unresolved":
                tags.append("mcp_tool_annotations_unresolved")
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
                        f"(inputSchema={schema_state}, readOnlyHint={ro}, destructiveHint={destr}, annotations={ann_state})."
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
                        "schema_state": schema_state,
                        "annotations_state": ann_state,
                        "language": "ts_js",
                    },
                )

    _TS_NON_VALUE_TOOL_TYPES = frozenset({"true", "false", "null", "undefined", "Tool", "any", "unknown", "never", "object", "boolean"})
    _unclosed_tools_arr_hit = False
    _has_mcp_file_signal = bool(
        (has_mcp_import and not is_mcp_client_only_file)
        or re.search(r"\b(?:ListToolsRequestSchema|inputSchema|readOnlyHint|destructiveHint)\b", code_no_comments)
    )
    if _has_mcp_file_signal and not is_mcp_client_only_file:
        def _ts_var_mutated(var_nm: str) -> bool:
            return bool(re.search(rf"\b{re.escape(var_nm)}\s*\.\s*(?:concat|push|unshift|splice)\s*\(", code_no_comments_no_strings))

        for arr_m in re.finditer(r"\btools[ \t]{0,16}:[ \t]{0,16}", code_no_comments):
            m_line = _js_line_no(arr_m.start())
            val_start = arr_m.end()
            if val_start >= _n_nc:
                continue
            # Skip TS interface/type declarations, variable type annotations (`const tools: Tool[] = ...`), and class fields (`private tools: Tool[] = ...`)
            ln_txt = code_no_comments[line_start_offsets[m_line - 1] : arr_m.start()] if m_line - 1 < len(line_start_offsets) else ""
            if re.match(r"^\s*(?:export\s+)?(?:const|let|var|private|public|protected|readonly|static|interface|type)\b", ln_txt):
                continue
            first_ch = code_no_comments[val_start]
            if first_ch == "{":
                # Skip capabilities `{ tools: {} }` or TS object type
                continue
            if first_ch == "[":
                if _unclosed_tools_arr_hit:
                    continue
                arr_end = bracket_match.get(val_start)
                if arr_end is not None:
                    # R8-25 (TS): Detect `[...].concat(...)` / `.push` / `.unshift` / `.splice` chained on inline tools array
                    after_arr = code_no_comments_no_strings[arr_end + 1 : min(_n_nc, arr_end + 60)].lstrip()
                    if re.match(r"^\.\s*(?:concat|push|unshift|splice)\s*\(", after_arr):
                        _emit_js_mcp_count_unresolved(
                            m_line,
                            f"MCP `tools: [...]` chains dynamic array method at line {m_line}; MCP tool count could not be fully resolved statically.",
                        )
                    else:
                        _parse_js_tools_array_literal(code_no_comments[val_start : arr_end + 1], m_line)
                else:
                    _unclosed_tools_arr_hit = True
                    _emit_js_mcp_count_unresolved(
                        m_line,
                        f"Unclosed MCP `tools: [` array literal at line {m_line}; tool count unresolved.",
                    )
                continue

            # Extract balanced RHS expression up to `,`, `}`, `)`, `;`, or newline at depth 0
            k_rhs = val_start
            d_p = 0
            d_b = 0
            d_c = 0
            s_rhs: str | None = None
            rhs_limit = min(_n_nc, val_start + 2000)
            while k_rhs < rhs_limit:
                ch_r = code_no_comments[k_rhs]
                if s_rhs:
                    if ch_r == "\\" and k_rhs + 1 < rhs_limit:
                        k_rhs += 2
                        continue
                    if ch_r == s_rhs:
                        s_rhs = None
                else:
                    if ch_r in ('"', "'", "`"):
                        s_rhs = ch_r
                    elif ch_r == "(":
                        d_p += 1
                    elif ch_r == ")":
                        if d_p == 0:
                            break
                        d_p -= 1
                    elif ch_r == "[":
                        d_b += 1
                    elif ch_r == "]":
                        if d_b == 0:
                            break
                        d_b -= 1
                    elif ch_r == "{":
                        d_c += 1
                    elif ch_r == "}":
                        if d_c == 0:
                            break
                        d_c -= 1
                    elif d_p == 0 and d_b == 0 and d_c == 0 and ch_r in (",", ";", "\n"):
                        break
                k_rhs += 1
            raw_rhs = _strip_js_ts_casts(code_no_comments[val_start:k_rhs].strip())
            if not raw_rhs or raw_rhs in _TS_NON_VALUE_TOOL_TYPES or raw_rhs.endswith("[]") or re.match(r"^(?:Array|ReadonlyArray|Record)<", raw_rhs):
                continue
            if re.fullmatch(r"[A-Za-z_$][\w$]*", raw_rhs):
                entries = js_bindings.get(raw_rhs)
                if entries:
                    chosen_ln, chosen_rhs = entries[0]
                    for ln_b, rhs_b in entries:
                        if ln_b <= m_line:
                            chosen_ln, chosen_rhs = ln_b, rhs_b
                    chosen_rhs = _strip_js_ts_casts(chosen_rhs)
                    if _ts_var_mutated(raw_rhs) or re.search(r"\]\s*\.\s*(?:concat|push|unshift|splice)\s*\(", chosen_rhs):
                        _emit_js_mcp_count_unresolved(
                            m_line,
                            f"MCP `tools: {raw_rhs}` is dynamically mutated (`.push`/`.concat`/`.unshift`/`.splice`); MCP tool count could not be fully resolved statically.",
                        )
                    elif chosen_rhs.startswith("["):
                        _parse_js_tools_array_literal(chosen_rhs, chosen_ln)
                    else:
                        _emit_js_mcp_count_unresolved(
                            m_line,
                            f"MCP `tools: {raw_rhs}` does not resolve to an array literal; tool count unresolved.",
                        )
                elif raw_rhs in js_imported_names or has_list_tools_schema:
                    _emit_js_mcp_count_unresolved(
                        m_line,
                        f"MCP `tools: {raw_rhs}` references an unresolved or imported symbol; tool count unresolved.",
                    )
            elif has_list_tools_schema:
                _emit_js_mcp_count_unresolved(
                    m_line,
                    f"MCP `tools:` uses a non-literal expression (`{raw_rhs[:40]}`); tool count unresolved.",
                )

        # R7-1: Recognize ES6 shorthand `return { tools }` / `({ tools })` when `tools` is a same-file array binding
        for sh_m in re.finditer(r"\{[ \t\r\n]*tools(?=[ \t\r\n]*[,}])", code_no_comments):
            open_b = sh_m.start()
            close_b = brace_match.get(open_b)
            if close_b is None:
                continue
            # Exclude destructuring (`const { tools } = ...`, `for (const { tools } of ...)`) and function params (`({ tools }) =>`)
            after_b = code_no_comments[close_b + 1 : min(_n_nc, close_b + 120)]
            if re.match(r"^(?:[ \t]*:[^=\n]+)?[ \t]*(?:=(?!=)|of\b|in\b)", after_b):
                continue
            if re.match(r"^[ \t]*\)[ \t]*(?::[^{=]+)?=>", after_b):
                continue
            before_b = code_no_comments[max(0, open_b - 60) : open_b]
            if re.search(r"\b(?:const|let|var|function|interface|type)\b[^;{}\n]*$", before_b):
                continue
            m_line = _js_line_no(open_b)
            entries = js_bindings.get("tools")
            if entries:
                chosen_ln, chosen_rhs = entries[0]
                for ln_b, rhs_b in entries:
                    if ln_b <= m_line:
                        chosen_ln, chosen_rhs = ln_b, rhs_b
                chosen_rhs = _strip_js_ts_casts(chosen_rhs)
                if _ts_var_mutated("tools") or re.search(r"\]\s*\.\s*(?:concat|push|unshift|splice)\s*\(", chosen_rhs):
                    _emit_js_mcp_count_unresolved(
                        m_line,
                        "MCP shorthand `{ tools }` is dynamically mutated (`.push`/`.concat`/`.unshift`/`.splice`); MCP tool count could not be fully resolved statically.",
                    )
                elif chosen_rhs.startswith("["):
                    _parse_js_tools_array_literal(chosen_rhs, chosen_ln)
                elif has_list_tools_schema:
                    _emit_js_mcp_count_unresolved(
                        m_line,
                        "MCP shorthand `{ tools }` does not resolve to an array literal; tool count unresolved.",
                    )
            elif has_list_tools_schema:
                _emit_js_mcp_count_unresolved(
                    m_line,
                    "MCP shorthand `{ tools }` could not be resolved to a local array; tool count unresolved.",
                )

    # 3b. Registration calls: dot, optional-chain, bracket, generic type args, leading chained dot, bound alias, and multi-per-line (A-1, R5-1, R5-43, R6-15)
    bound_reg_idents: set[str] = set()
    for bm in re.finditer(
        r"\b(?:const|let|var)[ \t]+([A-Za-z_$][\w$]*)[ \t]*=[ \t]*([A-Za-z_$][\w$.]{0,120})\??\.(registerTool|addTool)\s*\.\s*bind\s*\(",
        code_no_comments,
    ):
        b_var, b_obj, b_meth = bm.group(1), bm.group(2), bm.group(3)
        # Skip method monkey-patch interceptors (`const orig = server.registerTool.bind(server); server.registerTool = ...`)
        after_bind = code_no_comments[bm.end() : bm.end() + 200]
        if re.search(rf"\b{re.escape(b_obj)}\.{re.escape(b_meth)}[ \t]*=(?!=)", after_bind):
            continue
        bound_reg_idents.add(b_var)
    for bm in re.finditer(
        r"""\b(?:const|let|var)[ \t]+([A-Za-z_$][\w$]*)[ \t]*=[ \t]*([A-Za-z_$][\w$.]{0,120})\??\[[ \t]*['"](registerTool|addTool)['"][ \t]*\]\s*\.\s*bind\s*\(""",
        code_no_comments,
    ):
        b_var, b_obj, b_meth = bm.group(1), bm.group(2), bm.group(3)
        after_bind = code_no_comments[bm.end() : bm.end() + 200]
        if re.search(rf"\b{re.escape(b_obj)}\.{re.escape(b_meth)}[ \t]*=(?!=)", after_bind):
            continue
        bound_reg_idents.add(b_var)

    reg_dot_re = re.compile(
        r"(?<![\w$.])([A-Za-z_$][\w$.]{0,120})\??\.(registerTool|tool|addTool)(?:<[^>()\n]{1,120}>)?[ \t]{0,16}\("
    )
    reg_bracket_re = re.compile(
        r"""(?<![\w$.])([A-Za-z_$][\w$.]{0,120})\??\[[ \t]*['"](registerTool|tool|addTool)['"][ \t]*\](?:<[^>()\n]{1,120}>)?[ \t]{0,16}\("""
    )
    reg_chained_re = re.compile(
        r"^[ \t]*\.(registerTool|tool|addTool)(?:<[^>()\n]{1,120}>)?[ \t]{0,16}\("
    )
    reg_bound_re = (
        re.compile(
            rf"(?<![.\w$])({'|'.join(re.escape(b) for b in sorted(bound_reg_idents))})(?:<[^>()\n]{{1,120}}>)?[ \t]{{0,16}}\("
        )
        if bound_reg_idents
        else None
    )

    code_lines_nc = [ln.rstrip("\r") for ln in code_no_comments.split("\n")]
    reg_sites: list[tuple[int, int, str]] = []  # (line_no, open_paren_col, method_name)
    seen_reg_sites: set[tuple[int, int]] = set()
    for idx, cln in enumerate(code_lines_no_str, start=1):
        nc_ln = code_lines_nc[idx - 1] if idx - 1 < len(code_lines_nc) else cln
        if "registerTool.bind(" in nc_ln or re.search(r"\bregisterTool[ \t]*=", cln):
            continue
        for m_reg in reg_dot_re.finditer(cln):
            recv = (m_reg.group(1) or "").lower()
            method = m_reg.group(2) or ""
            if method == "registerTool" or has_mcp_import or any(tok in recv for tok in ("mcp", "server")):
                col = m_reg.end() - 1
                if (idx, col) not in seen_reg_sites:
                    seen_reg_sites.add((idx, col))
                    reg_sites.append((idx, col, method))
        for m_br in reg_bracket_re.finditer(nc_ln):
            recv = (m_br.group(1) or "").lower()
            method = m_br.group(2) or ""
            if method == "registerTool" or has_mcp_import or any(tok in recv for tok in ("mcp", "server")):
                col = m_br.end() - 1
                if (idx, col) not in seen_reg_sites:
                    seen_reg_sites.add((idx, col))
                    reg_sites.append((idx, col, method))
        m_ch = reg_chained_re.match(cln)
        if m_ch:
            method = m_ch.group(1) or ""
            if method == "registerTool" or has_mcp_import:
                col = m_ch.end() - 1
                if (idx, col) not in seen_reg_sites:
                    seen_reg_sites.add((idx, col))
                    reg_sites.append((idx, col, method))
        if reg_bound_re is not None:
            for m_bd in reg_bound_re.finditer(cln):
                col = m_bd.end() - 1
                if (idx, col) not in seen_reg_sites:
                    seen_reg_sites.add((idx, col))
                    reg_sites.append((idx, col, "registerTool"))
    reg_sites.sort()

    # R8-28 & R9-23: Only exclude `inputSchema: <param>.inputSchema` when inside a `.map(...)` callback whose parameter IS `<param>`
    def _is_map_callback_schema_passthrough(line_idx: int, nc_line: str) -> bool:
        pm = re.search(
            r"\binputSchema[ \t]{0,16}:[ \t]{0,16}(?:([A-Za-z_$][\w$]*)\.(?:inputSchema|input_schema|parameters)\b|JSON\.stringify\(\s*([A-Za-z_$][\w$]*)\.(?:inputSchema|input_schema|parameters)\s*\))",
            nc_line,
        )
        if not pm:
            return False
        recv_id = pm.group(1) or pm.group(2) or ""
        if not recv_id or line_idx - 1 >= len(line_start_offsets):
            return False
        ln_off = line_start_offsets[line_idx - 1]
        pre_s = max(0, ln_off - 600)
        pre_txt = code_no_comments_no_strings[pre_s:ln_off]
        for mm in re.finditer(r"\.map\s*\(", pre_txt):
            open_p = pre_s + mm.end() - 1
            close_p = paren_match.get(open_p)
            if close_p is not None and close_p <= ln_off:
                continue
            cb_head = code_no_comments_no_strings[open_p + 1 : min(ln_off, open_p + 160)].lstrip()
            cb_m = re.match(
                r"(?:async[ \t]+)?(?:\(([^)]*)\)|([A-Za-z_$][\w$]*))[ \t]*(?::[^{=]+)?=>|(?:async[ \t]+)?function[ \t]*[A-Za-z_$0-9]*\(([^)]*)\)",
                cb_head,
            )
            if cb_m:
                raw_p = cb_m.group(1) if cb_m.group(1) is not None else (cb_m.group(2) if cb_m.group(2) is not None else (cb_m.group(3) or ""))
                for part in raw_p.split(","):
                    p_nm = re.sub(r"[:=].*$", "", part.strip().lstrip(".")).strip()
                    if p_nm == recv_id:
                        return True
        return False

    # Check whether file is purely TS type/interface declarations (no runtime statements)
    schema_or_ann_lines = [
        idx
        for idx, cln in enumerate(code_lines_no_str, start=1)
        if re.search(r"\b(?:inputSchema|readOnlyHint|destructiveHint)[ \t]{0,16}:", cln)
        and not re.match(r"^\s*(?:export\s+)?(?:interface|type)\b", cln)
        and not _is_map_callback_schema_passthrough(
            idx, code_lines_nc[idx - 1] if idx - 1 < len(code_lines_nc) else ""
        )
    ]

    def _slice_balanced_call(start_line_idx: int, start_paren_col: int) -> tuple[str, int]:
        """O(1) balanced `(...)` slice using precomputed `paren_match` on `code_no_comments` (R7-4)."""
        if start_line_idx - 1 < len(line_start_offsets):
            p_off = line_start_offsets[start_line_idx - 1] + start_paren_col
            if 0 <= p_off < _n_nc and code_no_comments[p_off] == "(":
                c_off = paren_match.get(p_off)
                if c_off is not None:
                    call_nc_slice = code_no_comments[p_off : c_off + 1]
                    end_ln = start_line_idx + call_nc_slice.count("\n")
                    return call_nc_slice, end_ln
                # Unclosed `(`: cap slice strictly to prevent O(N^2) rescanning
                end_cap = min(_n_nc, p_off + 4000)
                call_nc_slice = code_no_comments[p_off:end_cap]
                return call_nc_slice, start_line_idx + call_nc_slice.count("\n")
        return "", start_line_idx

    def _js_reg_in_loop_or_wrapper(reg_line_idx: int, reg_col_pos: int, arg_expr: str) -> bool:
        """R7-7 & R8-26: Return True if a JS MCP registration sits inside a braced/braceless loop, iterator, or arrow/function wrapper using a parameter."""
        arg_idents: set[str] = set()
        if arg_expr.startswith("`") and "${" in arg_expr:
            for interp in re.findall(r"\$\{([^}]+)\}", arg_expr):
                for id_m in re.findall(r"[A-Za-z_$][\w$]*", interp):
                    arg_idents.add(id_m)
        elif not re.fullmatch(r"""['"][^'"]*['"]|`[^`$]*`""", arg_expr):
            root_m = re.match(r"^([A-Za-z_$][\w$]*)", arg_expr)
            if root_m:
                arg_idents.add(root_m.group(1))

        def _extract_param_names(raw_params: str) -> set[str]:
            pnames: set[str] = set()
            for part in raw_params.split(","):
                p_clean = part.strip().lstrip(".")
                p_clean = re.sub(r"[:=].*$", "", p_clean).strip()
                for id_m in re.findall(r"[A-Za-z_$][\w$]*", p_clean):
                    pnames.add(id_m)
            return pnames

        def _braceless_body_reaches_call(between: str) -> bool:
            """R9-24: True only if a braceless statement between a loop/arrow header and `call_abs` was not terminated by ASI/closing paren."""
            p_bal = 0
            last_tok = ""
            i_b = 0
            nb = len(between)
            while i_b < nb:
                ch_b = between[i_b]
                if ch_b == "(":
                    p_bal += 1
                    last_tok = "("
                    i_b += 1
                    continue
                if ch_b == ")":
                    p_bal -= 1
                    if p_bal < 0:
                        return False
                    last_tok = ")"
                    i_b += 1
                    continue
                if ch_b == "\n":
                    if p_bal == 0 and last_tok and last_tok not in (
                        "(", "[", ",", ".", "?", ":", "=", "+", "-", "*", "/", "&", "|", "=>",
                        "return", "await", "yield", "throw", "else", "do",
                    ):
                        # Completed single-statement body ended before this newline (ASI)
                        return False
                    i_b += 1
                    continue
                if ch_b in (" ", "\t", "\r"):
                    i_b += 1
                    continue
                if ch_b == "=" and i_b + 1 < nb and between[i_b + 1] == ">":
                    last_tok = "=>"
                    i_b += 2
                    continue
                if ch_b.isalpha() or ch_b in ("_", "$"):
                    j_w = i_b + 1
                    while j_w < nb and (between[j_w].isalnum() or between[j_w] in ("_", "$")):
                        j_w += 1
                    word = between[i_b:j_w]
                    # Skip chained braceless `if (...)` / `for (...)` / `while (...)` header at depth 0
                    if p_bal == 0 and word in ("if", "for", "while"):
                        k_w = j_w
                        while k_w < nb and between[k_w] in (" ", "\t", "\r", "\n"):
                            k_w += 1
                        if word == "for" and between[k_w : k_w + 5] == "await":
                            k_w += 5
                            while k_w < nb and between[k_w] in (" ", "\t", "\r", "\n"):
                                k_w += 1
                        if k_w < nb and between[k_w] == "(":
                            d_in = 1
                            k_w += 1
                            while k_w < nb and d_in > 0:
                                if between[k_w] == "(":
                                    d_in += 1
                                elif between[k_w] == ")":
                                    d_in -= 1
                                k_w += 1
                            last_tok = ""
                            i_b = k_w
                            continue
                    last_tok = word
                    i_b = j_w
                    continue
                last_tok = ch_b
                i_b += 1
            return True

        # R8-26 & R9-24: Check immediate braceless prefix before the call, ONLY when the header's body actually encloses `call_abs`
        if reg_line_idx - 1 < len(line_start_offsets):
            call_abs = line_start_offsets[reg_line_idx - 1] + reg_col_pos
            pre_start = max(0, call_abs - 1500)
            pre_raw = code_no_comments_no_strings[pre_start:call_abs]
            # Trim back to the last unmatched `{` or `;` at paren depth 0
            p_d = 0
            cut = 0
            for k_b in range(len(pre_raw) - 1, -1, -1):
                c_b = pre_raw[k_b]
                if c_b == ")":
                    p_d += 1
                elif c_b == "(":
                    if p_d > 0:
                        p_d -= 1
                elif p_d == 0 and c_b in ("{", ";", "}"):
                    cut = k_b + 1
                    break
            stmt_pre = pre_raw[cut:]
            stmt_base = pre_start + cut
            for lm in re.finditer(r"\b(?:for(?:\s+await)?|while)\s*\(", stmt_pre):
                open_p = stmt_base + lm.end() - 1
                close_p = paren_match.get(open_p)
                if close_p is not None and close_p < call_abs:
                    if _braceless_body_reaches_call(code_no_comments_no_strings[close_p + 1 : call_abs]):
                        return True
            for dm in re.finditer(r"\bdo\b", stmt_pre):
                if _braceless_body_reaches_call(code_no_comments_no_strings[stmt_base + dm.end() : call_abs]):
                    return True
            if "=>" in stmt_pre:
                for mm in re.finditer(r"\.(?:forEach|map|flatMap|reduce)\s*\(", stmt_pre):
                    open_p = stmt_base + mm.end() - 1
                    close_p = paren_match.get(open_p)
                    if close_p is None or close_p > call_abs:
                        return True
                if arg_idents:
                    for am in re.finditer(r"(?:\(([^)]*)\)|([A-Za-z_$][\w$]*))[ \t]*(?::[^{=]+)?=>", stmt_pre):
                        rp = am.group(1) if am.group(1) is not None else (am.group(2) or "")
                        if arg_idents & _extract_param_names(rp):
                            if _braceless_body_reaches_call(code_no_comments_no_strings[stmt_base + am.end() : call_abs]):
                                return True

        depth_c = 0
        min_ln = max(0, reg_line_idx - 1 - 150)
        for li in range(reg_line_idx - 1, min_ln - 1, -1):
            ln_s = code_lines_no_str[li] if li < len(code_lines_no_str) else ""
            if li == reg_line_idx - 1:
                ln_s = ln_s[:reg_col_pos]
            for ch_b in reversed(ln_s):
                if ch_b == "}":
                    depth_c += 1
                elif ch_b == "{":
                    depth_c -= 1
                    if depth_c < 0:
                        depth_c = 0
                        # R8-26: Scan header back without 2-line cap (stop at previous `;`, `}`, or start of file)
                        hdr_lines: list[str] = []
                        for j in range(li, -1, -1):
                            j_ln = code_lines_nc[j] if j < len(code_lines_nc) else ""
                            hdr_lines.append(j_ln)
                            if j < li and (";" in j_ln or "}" in j_ln or "{" in j_ln):
                                break
                        hdr = " ".join(reversed(hdr_lines))
                        if re.search(r"\b(?:for(?:\s+await)?|while)\s*\(|\bdo\s*\{|\.(?:forEach|map|flatMap|reduce)\s*\(", hdr):
                            return True
                        if arg_idents:
                            for pm in re.finditer(
                                r"(?:\bfunction\b[ \t]*[A-Za-z_$]?[\w$]*[ \t]*\(([^)]*)\)|(?:async[ \t]+)?\(([^)]*)\)[ \t]*(?::[^{=]+)?=>|(?:async[ \t]+)?([A-Za-z_$][\w$]*)[ \t]*=>|(?:async[ \t]+)?[A-Za-z_$][\w$]*[ \t]*\(([^)]*)\)[ \t]*(?::[^{]+)?\{)",
                                hdr,
                            ):
                                raw_params = pm.group(1) or pm.group(2) or pm.group(3) or pm.group(4) or ""
                                if arg_idents & _extract_param_names(raw_params):
                                    return True
        return False

    _MAX_JS_MCP_REG_SITES = 2000
    reg_lines = [ln for ln, _, _ in reg_sites]
    if len(reg_sites) > _MAX_JS_MCP_REG_SITES:
        _emit_js_mcp_count_unresolved(
            reg_sites[0][0],
            f"File exceeds static MCP registration scan limit ({len(reg_sites)} sites > {_MAX_JS_MCP_REG_SITES}); tool count unresolved.",
        )
    elif reg_sites:
        for reg_idx, reg_col, reg_method in reg_sites:
            call_nc, call_end_idx = _slice_balanced_call(reg_idx, reg_col)
            args = _split_js_top_level_args(call_nc)

            # Determine tool name; single-object `addTool({ name, parameters, annotations })` reads `name:` from object (R7-7)
            tool_name = Path(rel_path).stem
            tool_name_unresolved = False
            first_arg_clean = _strip_js_ts_casts(args[0]) if args else ""
            # R8-31: `addTool(ident)` or `server.tool(...spread)` / single-ident arg -> count/schema could not be fully resolved
            if reg_method in ("addTool", "tool") and (
                any(_strip_js_ts_casts(a).startswith("...") for a in args)
                or (len(args) == 1 and bool(re.fullmatch(r"[A-Za-z_$][\w$]*", first_arg_clean)))
            ):
                _emit_js_mcp_count_unresolved(
                    reg_idx,
                    f"MCP `{reg_method}(...)` at line {reg_idx} passes an identifier or spread argument; MCP tool count could not be fully resolved statically.",
                )
                continue
            is_single_obj_add_tool = (
                reg_method == "addTool"
                and len(args) == 1
                and first_arg_clean.startswith("{")
                and first_arg_clean.endswith("}")
            )
            if is_single_obj_add_tool:
                nm_prop = _extract_js_object_prop(first_arg_clean, "name")
                if nm_prop:
                    nm_clean = _strip_js_ts_casts(nm_prop)
                    str_nm = re.fullmatch(r"""['"]([^'"]+)['"]|`([^`$]+)`""", nm_clean)
                    if str_nm:
                        tool_name = str_nm.group(1) or str_nm.group(2) or tool_name
                    elif _js_reg_in_loop_or_wrapper(reg_idx, reg_col, nm_clean):
                        tool_name_unresolved = True
                elif _js_reg_in_loop_or_wrapper(reg_idx, reg_col, first_arg_clean):
                    tool_name_unresolved = True
            elif args:
                first_arg = first_arg_clean
                str_m = re.fullmatch(r"""['"]([^'"]+)['"]|`([^`$]+)`""", first_arg)
                if str_m:
                    tool_name = str_m.group(1) or str_m.group(2) or tool_name
                elif re.fullmatch(r"[A-Za-z_$][\w$]*", first_arg):
                    name_rhs = _lookup_js_binding(js_bindings, first_arg, reg_idx)
                    if name_rhs:
                        n_m = re.fullmatch(r"""['"]([^'"]+)['"]|`([^`$]+)`""", _strip_js_ts_casts(name_rhs))
                        if n_m:
                            tool_name = n_m.group(1) or n_m.group(2) or tool_name
                        elif _js_reg_in_loop_or_wrapper(reg_idx, reg_col, first_arg):
                            tool_name_unresolved = True
                        else:
                            tool_name = first_arg
                    elif _js_reg_in_loop_or_wrapper(reg_idx, reg_col, first_arg):
                        tool_name_unresolved = True
                    else:
                        tool_name = first_arg
                else:
                    if _js_reg_in_loop_or_wrapper(reg_idx, reg_col, first_arg):
                        tool_name_unresolved = True
                    else:
                        tool_name = first_arg[:60]

            has_schema = False
            schema_state = "missing"
            ro: bool | None = None
            destr: bool | None = None
            ann_state = "missing"

            is_register_tool = reg_method == "registerTool"
            if is_single_obj_add_tool:
                # R7-7: FastMCP TS `server.addTool({ name, parameters | inputSchema, annotations, execute })`
                s_prop, s_sp_unres = _extract_js_prop_with_spreads(first_arg_clean, "inputSchema", js_bindings, reg_idx)
                if s_prop is None:
                    s_prop, s_sp_unres2 = _extract_js_prop_with_spreads(first_arg_clean, "parameters", js_bindings, reg_idx)
                    s_sp_unres = s_sp_unres or s_sp_unres2
                if s_prop is None and s_sp_unres:
                    has_schema, schema_state = False, "unresolved"
                else:
                    has_schema, schema_state = _resolve_js_schema_prop(
                        s_prop, js_bindings, js_imported_names, reg_idx, shape_cache=js_schema_cache
                    )
                ann_prop, ann_sp_unres = _extract_js_prop_with_spreads(
                    first_arg_clean, "annotations", js_bindings, reg_idx
                )
                ro, destr, ann_state = _resolve_js_annotations_prop(
                    ann_prop,
                    first_arg_clean,
                    js_bindings,
                    reg_idx,
                    had_unresolved_parent_spread=ann_sp_unres,
                )
            elif is_register_tool and len(args) >= 2:
                # server.registerTool(name, config, handler)
                cfg_expr = _strip_js_ts_casts(args[1])
                cfg_obj: str | None = None
                if cfg_expr.startswith("{"):
                    cfg_obj = cfg_expr
                elif re.fullmatch(r"[A-Za-z_$][\w$]*", cfg_expr):
                    resolved_cfg = _lookup_js_binding(js_bindings, cfg_expr, reg_idx)
                    if resolved_cfg is not None:
                        resolved_cfg = _strip_js_ts_casts(resolved_cfg)
                        if resolved_cfg.startswith("{"):
                            cfg_obj = resolved_cfg
                        else:
                            schema_state = "unresolved"
                            ann_state = "unresolved"
                    else:
                        # Definition passed by reference from another module or parameter
                        schema_state = "unresolved"
                        ann_state = "unresolved"
                else:
                    schema_state = "unresolved"
                    ann_state = "unresolved"

                if cfg_obj is not None:
                    schema_prop, schema_sp_unres = _extract_js_prop_with_spreads(
                        cfg_obj, "inputSchema", js_bindings, reg_idx
                    )
                    if schema_prop is None and schema_sp_unres:
                        has_schema, schema_state = False, "unresolved"
                    else:
                        has_schema, schema_state = _resolve_js_schema_prop(
                            schema_prop, js_bindings, js_imported_names, reg_idx, shape_cache=js_schema_cache
                        )
                    # R5-14 & R5-55: Explicit `inputSchema: {}` combined with a 0-arg or `_`-prefixed unused first-arg handler
                    # is a valid no-parameters tool; otherwise distinguish empty schema with handler args from missing key
                    if (
                        schema_state == "missing"
                        and schema_prop is not None
                        and re.fullmatch(r"\{\s*\}", _strip_js_ts_casts(schema_prop))
                    ):
                        handler_expr = _strip_js_ts_casts(args[2]) if len(args) >= 3 else ""
                        is_no_arg_handler = bool(
                            handler_expr
                            and (
                                re.match(r"^(?:async[ \t]+)?(?:function[ \t]*)?\([ \t]*\)", handler_expr)
                                or re.match(r"^(?:async[ \t]+)?(?:function[ \t]*)?\([ \t]*_[A-Za-z0-9_$]*(?:[ \t]*:[^,)=]+)?(?:[ \t]*,|[ \t]*\))", handler_expr)
                                or re.match(r"^(?:async[ \t]+)?_[A-Za-z0-9_$]*[ \t]*=>", handler_expr)
                            )
                        )
                        if is_no_arg_handler:
                            has_schema, schema_state = True, "declared"
                        else:
                            has_schema, schema_state = False, "empty_with_args"
                    ann_prop, ann_sp_unres = _extract_js_prop_with_spreads(
                        cfg_obj, "annotations", js_bindings, reg_idx
                    )
                    ro, destr, ann_state = _resolve_js_annotations_prop(
                        ann_prop,
                        cfg_obj,
                        js_bindings,
                        reg_idx,
                        had_unresolved_parent_spread=ann_sp_unres,
                    )
            else:
                # server.tool(name, [desc], [schemaOrConfig], [annotations], handler) / addTool(...) (R10-20)
                def _is_js_handler_expr(expr: str) -> bool:
                    s_h = _strip_js_ts_casts(expr)
                    if not s_h:
                        return False
                    return bool(
                        re.match(r"^(?:async\s+)?function\b", s_h)
                        or re.match(r"^(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*(?::[^=>]+)?=>", s_h)
                    )

                if len(args) >= 3 or (len(args) == 2 and _is_js_handler_expr(args[-1])):
                    non_handler_args = args[1:-1]
                else:
                    non_handler_args = args[1:]
                # R11-11: Filter out pure string literals, same-file string constants (`READ_DESCRIPTION`, `DESCS.read`), and handler functions
                def _is_js_string_const_expr(expr: str) -> bool:
                    s_c = _strip_js_ts_casts(expr)
                    if not s_c:
                        return False
                    if re.fullmatch(r"""['"`][\s\S]*['"`]""", s_c):
                        return True
                    if re.fullmatch(r"[A-Za-z_$][\w$]*", s_c):
                        lu_s = _lookup_js_binding(js_bindings, s_c, reg_idx)
                        if lu_s is not None and re.fullmatch(r"""['"`][\s\S]*['"`]""", _strip_js_ts_casts(lu_s)):
                            return True
                    m_mem = re.fullmatch(r"([A-Za-z_$][\w$]*)\.([A-Za-z_$][\w$]*)", s_c)
                    if m_mem and m_mem.group(2) != "shape":
                        lu_obj = _lookup_js_binding(js_bindings, m_mem.group(1), reg_idx)
                        if lu_obj is not None and lu_obj.lstrip().startswith("{"):
                            prop_v = _extract_js_object_prop(_strip_js_ts_casts(lu_obj), m_mem.group(2))
                            if prop_v is not None and re.fullmatch(r"""['"`][\s\S]*['"`]""", _strip_js_ts_casts(prop_v)):
                                return True
                    return False

                def _is_js_explicit_schema_cand(expr: str) -> bool:
                    s_c = _strip_js_ts_casts(expr)
                    if s_c.startswith("{"):
                        if _extract_js_object_prop(s_c, "inputSchema") is not None:
                            return True
                        return bool(re.search(r"\bz\s*\.", s_c) or _extract_js_object_prop(s_c, "type") is not None)
                    return bool(re.match(r"^z\s*\.\s*object\s*\(", s_c) or re.fullmatch(r"[A-Za-z_$][\w$]*\s*\.\s*shape", s_c))

                candidate_args = [
                    _strip_js_ts_casts(a)
                    for a in non_handler_args
                    if not _is_js_string_const_expr(a)
                    and not _is_js_handler_expr(a)
                ]
                # R11-11: If the description-position arg is followed by an explicit schema object/zod expression, drop the description arg
                if (
                    len(candidate_args) >= 2
                    and not _is_js_explicit_schema_cand(candidate_args[0])
                    and any(_is_js_explicit_schema_cand(later) for later in candidate_args[1:])
                ):
                    candidate_args = candidate_args[1:]
                for cand in candidate_args:
                    resolved = cand
                    cand_is_ident = bool(re.fullmatch(r"[A-Za-z_$][\w$]*", cand))
                    if cand_is_ident:
                        lu = _lookup_js_binding(js_bindings, cand, reg_idx)
                        if lu is None:
                            if schema_state == "missing":
                                schema_state = "unresolved"
                            elif ann_state == "missing":
                                ann_state = "unresolved"
                            continue
                        resolved = _strip_js_ts_casts(lu)
                    if resolved.startswith("{"):
                        has_in_schema_prop = _extract_js_object_prop(resolved, "inputSchema") is not None
                        has_ann_prop = _extract_js_object_prop(resolved, "annotations") is not None
                        has_hint_prop = (
                            _extract_js_object_prop(resolved, "readOnlyHint") is not None
                            or _extract_js_object_prop(resolved, "destructiveHint") is not None
                        )
                        has_ann_meta_only = (
                            not has_in_schema_prop
                            and not re.search(r"\bz\s*\.", resolved)
                            and _extract_js_object_prop(resolved, "type") is None
                            and (
                                has_hint_prop
                                or has_ann_prop
                                or _extract_js_object_prop(resolved, "title") is not None
                                or _extract_js_object_prop(resolved, "idempotentHint") is not None
                                or _extract_js_object_prop(resolved, "openWorldHint") is not None
                            )
                        )
                        if has_in_schema_prop:
                            has_schema, schema_state = _resolve_js_schema_prop(
                                _extract_js_object_prop(resolved, "inputSchema"),
                                js_bindings,
                                js_imported_names,
                                reg_idx,
                                shape_cache=js_schema_cache,
                            )
                            ann_prop = _extract_js_object_prop(resolved, "annotations")
                            r2, d2, a2 = _resolve_js_annotations_prop(ann_prop, resolved, js_bindings, reg_idx)
                            if a2 != "missing" and ann_state == "missing":
                                ro, destr, ann_state = r2, d2, a2
                        elif has_ann_meta_only:
                            ann_prop = _extract_js_object_prop(resolved, "annotations")
                            r2, d2, a2 = _resolve_js_annotations_prop(ann_prop, resolved, js_bindings, reg_idx)
                            if a2 != "missing" and ann_state == "missing":
                                ro, destr, ann_state = r2, d2, a2
                        elif schema_state == "missing":
                            if re.fullmatch(r"\{\s*\}", resolved):
                                schema_state = "missing"
                            elif re.search(r"\bz\s*\.", resolved) or _extract_js_object_prop(resolved, "type") is not None:
                                # Zod shape object `{ arg: z.string() }` (with or without `...spread`) passed directly as paramsSchema
                                has_schema, schema_state = True, "declared"
                            else:
                                # Non-empty object expression (e.g. `{ ...common }` or custom shape) -> unresolved, never "declare none"
                                has_schema, schema_state = False, "unresolved"
                        elif ann_state == "missing":
                            r2, d2, a2 = _resolve_js_annotations_prop(None, resolved, js_bindings, reg_idx)
                            if a2 != "missing":
                                ro, destr, ann_state = r2, d2, a2
                    elif schema_state == "missing":
                        # R10-20 & R11-12: Non-string, non-handler schema expression (e.g. `S.shape`, `Imp.shape`, `defs.a`, `toShape(S)`, `z.object(...)`)
                        has_schema, schema_state = _resolve_js_schema_prop(
                            cand, js_bindings, js_imported_names, reg_idx, shape_cache=js_schema_cache
                        )
                    elif ann_state == "missing":
                        r2, d2, a2 = _resolve_js_annotations_prop(cand, "", js_bindings, reg_idx)
                        if a2 != "missing":
                            ro, destr, ann_state = r2, d2, a2

            tags = ["mcp_tool_defined"]
            if tool_name_unresolved:
                tags.append("mcp_tool_count_unresolved")
            if schema_state == "declared":
                tags.append("mcp_input_schema")
            elif schema_state == "unresolved":
                tags.append("mcp_input_schema_unresolved")
            if ann_state == "declared":
                tags.append("mcp_tool_annotations")
            elif ann_state == "unresolved":
                tags.append("mcp_tool_annotations_unresolved")
            if ro is True:
                tags.append("mcp_readonly_boundary")
            if destr is False:
                tags.append("mcp_non_destructive_declared")
            elif destr is True:
                tags.append("mcp_destructive_tool_declared")

            key = ("ts_mcp", reg_idx, reg_col)
            if key not in seen_keys:
                seen_keys.add(key)
                collector.add(
                    domain="mcp_agent_tools",
                    prefix="MCP",
                    control_tags=tags,
                    summary=(
                        f"TypeScript/JS MCP tool `{tool_name}` registered "
                        f"(inputSchema={schema_state}, readOnlyHint={ro}, destructiveHint={destr}, annotations={ann_state})."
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
                        "schema_state": schema_state,
                        "annotations_state": ann_state,
                        "language": "ts_js",
                    },
                )
    elif has_mcp_import and not is_mcp_client_only_file and not tools_array_found and schema_or_ann_lines:
        # R7-1: Never run standalone 1-of-1 fallback when ListToolsRequestSchema or >= 2 tool objects exist
        multi_tool_objects = (
            len(re.findall(r"\binputSchema[ \t]{0,16}:", code_no_comments)) >= 2
            or (len(re.findall(r"\bname[ \t]{0,16}:", code_no_comments)) >= 2 and len(schema_or_ann_lines) >= 2)
        )
        if has_list_tools_schema or multi_tool_objects:
            if not mcp_unresolved_emitted_in_file:
                _emit_js_mcp_count_unresolved(
                    schema_or_ann_lines[0],
                    f"MCP tool definitions in `{rel_path}` could not be enumerated as a static tools array; tool count unresolved.",
                )
        else:
            # Standalone runtime MCP tool config module (never fires for `import type` / interface-only files)
            first_idx = schema_or_ann_lines[0]
            window = "\n".join(lines[max(0, first_idx - 5) : min(len(lines), first_idx + 20)])
            window_nc = _mask_js_comments_and_strings(window, mask_strings=False)
            # R9-23: Resolve `inputSchema` value so member/imported refs (e.g. `shared.inputSchema`) produce `schema_state="unresolved"`
            schema_prop_val: str | None = None
            obj_start_m = re.search(r"\{", window_nc)
            if obj_start_m is not None:
                schema_prop_val = _extract_js_object_prop(window_nc[obj_start_m.start() :], "inputSchema")
            if schema_prop_val is not None:
                has_schema, schema_state = _resolve_js_schema_prop(
                    schema_prop_val, js_bindings, js_imported_names, first_idx
                )
            else:
                has_schema = _has_non_empty_js_input_schema(window_nc)
                schema_state = "declared" if has_schema else "missing"
            ro_m = re.search(r"\breadOnlyHint[ \t]{0,16}:[ \t]{0,16}(true|false)\b", window_nc)
            destr_m = re.search(r"\bdestructiveHint[ \t]{0,16}:[ \t]{0,16}(true|false)\b", window_nc)
            ro_key_present = bool(re.search(r"\breadOnlyHint[ \t]{0,16}:", window_nc))
            destr_key_present = bool(re.search(r"\bdestructiveHint[ \t]{0,16}:", window_nc))
            ro = (ro_m.group(1) == "true") if ro_m else None
            destr = (destr_m.group(1) == "true") if destr_m else None
            ann_unres = (ro_key_present and ro is None) or (destr_key_present and destr is None)
            tags = ["mcp_tool_defined"]
            if has_schema:
                tags.append("mcp_input_schema")
            elif schema_state == "unresolved":
                tags.append("mcp_input_schema_unresolved")
            if ann_unres:
                tags.append("mcp_tool_annotations_unresolved")
            elif ro is not None or destr is not None:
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
                    f"(inputSchema={schema_state}, readOnlyHint={ro}, destructiveHint={destr})."
                ),
                signal="positive" if destr is not True else "warning",
                file_path=rel_path,
                line_start=first_idx,
                line_end=min(len(lines), first_idx + 6),
                file_sha256=file_sha256,
                lines=lines,
                metadata={
                    "readOnlyHint": ro,
                    "destructiveHint": destr,
                    "has_input_schema": has_schema,
                    "schema_state": schema_state,
                    "language": "ts_js",
                },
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


_DOCKER_SHA256_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
_DOCKER_ARG_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:-|-)([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)")
_DOCKER_VERSION_TAG_RE = re.compile(r"^v?\d+(?:\.\d+)*")
_DOCKER_FLOATING_TAG_PREFIXES = (
    "latest",
    "lts",
    "stable",
    "mainline",
    "current",
    "edge",
    "nightly",
    "rolling",
    "alpha",
    "beta",
    "rc",
    "dev",
    "canary",
)


def _extract_dockerfile_heredocs(rest: str) -> list[tuple[str, bool]]:
    """Extract BuildKit heredoc (delimiter, strip_leading_tabs) tokens outside quotes, ignoring `<<<` and `<<x>>` (R5-26)."""
    delims: list[tuple[str, bool]] = []
    i = 0
    n = len(rest)
    in_sq = False
    in_dq = False
    while i < n:
        ch = rest[i]
        if in_sq:
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if in_dq:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_dq = False
            i += 1
            continue
        if ch == "'":
            in_sq = True
            i += 1
            continue
        if ch == '"':
            in_dq = True
            i += 1
            continue
        if ch == "<" and i + 1 < n and rest[i + 1] == "<":
            # Reject here-string `<<<` and shift operator `1<<n` (require whitespace or start before `<<`)
            prev_ok = i == 0 or rest[i - 1] in (" ", "\t")
            is_herestring = i + 2 < n and rest[i + 2] == "<"
            if prev_ok and not is_herestring:
                j = i + 2
                indented = False
                if j < n and rest[j] == "-":
                    indented = True
                    j += 1
                if j < n and rest[j] in ("'", '"'):
                    q = rest[j]
                    j += 1
                    end_q = rest.find(q, j)
                    if end_q != -1:
                        delim = rest[j:end_q]
                        after_ch = rest[end_q + 1] if end_q + 1 < n else ""
                        if delim and (after_ch in ("", " ", "\t", ";", "&", "|")):
                            delims.append((delim, indented))
                        i = end_q + 1
                        continue
                else:
                    m_tok = re.match(r"([A-Za-z0-9_.-]+)", rest[j:])
                    if m_tok:
                        delim = m_tok.group(1)
                        after_pos = j + m_tok.end()
                        after_ch = rest[after_pos] if after_pos < n else ""
                        # Reject `<<input>>` or non-boundary characters
                        if after_ch in ("", " ", "\t", ";", "&", "|", "/"):
                            delims.append((delim, indented))
                        i = after_pos
                        continue
        i += 1
    return delims


_DOCKER_ARG_MAX_LEN = 4096
_DOCKER_ARG_MAX_ITERS = 16
_DOCKER_ARG_UNRESOLVED_SENTINEL = "$__AEGIS_UNRESOLVED_EXPANSION__"
_DOCKER_VALID_USER_RE = re.compile(
    r"^(?:[+-]?\d+|[A-Za-z0-9_.-]+(?:\\+[A-Za-z0-9_.-]+)?)(?::(?:[+-]?\d+|[A-Za-z0-9_.-]+))?$"
)


def _expand_dockerfile_args(text: str, arg_map: Mapping[str, str]) -> str:
    """Resolve $VAR / ${VAR} / ${VAR:-default} in a Dockerfile string with strict length & iteration caps (R6-27, R7-18)."""
    if len(text) > _DOCKER_ARG_MAX_LEN or _DOCKER_ARG_UNRESOLVED_SENTINEL in text:
        return _DOCKER_ARG_UNRESOLVED_SENTINEL
    if "$" not in text:
        return text

    out = text
    for _ in range(_DOCKER_ARG_MAX_ITERS):
        chunks: list[str] = []
        total_len = 0
        last_end = 0
        changed = False
        overflow = False
        for m in _DOCKER_ARG_VAR_RE.finditer(out):
            prefix_piece = out[last_end : m.start()]
            total_len += len(prefix_piece)
            if total_len > _DOCKER_ARG_MAX_LEN:
                overflow = True
                break
            chunks.append(prefix_piece)

            name = m.group(1) or m.group(4) or ""
            op = m.group(2)
            default_val = m.group(3)
            if name in arg_map:
                val = arg_map[name]
                if val == _DOCKER_ARG_UNRESOLVED_SENTINEL:
                    overflow = True
                    break
                if op == ":-" and not val and default_val is not None:
                    rep = default_val
                else:
                    rep = val
            elif op in (":-", "-") and default_val is not None:
                rep = default_val
            else:
                rep = m.group(0)

            if rep != m.group(0):
                changed = True
            total_len += len(rep)
            if total_len > _DOCKER_ARG_MAX_LEN:
                overflow = True
                break
            chunks.append(rep)
            last_end = m.end()

        if overflow:
            return _DOCKER_ARG_UNRESOLVED_SENTINEL
        tail = out[last_end:]
        if total_len + len(tail) > _DOCKER_ARG_MAX_LEN:
            return _DOCKER_ARG_UNRESOLVED_SENTINEL
        chunks.append(tail)
        nxt = "".join(chunks)
        if not changed or nxt == out:
            return nxt
        out = nxt
    return _DOCKER_ARG_UNRESOLVED_SENTINEL


def _iter_dockerfile_instructions(lines: list[str]) -> tuple[list[tuple[int, str, str]], bool]:
    """Linear-time Dockerfile logical instruction parser handling escape directive, tabs, continuations, and BuildKit heredocs (A-4 / R5-26 / R6-28).

    Returns (instructions, had_unclosed_heredoc).
    """
    instructions: list[tuple[int, str, str]] = []
    n = len(lines)
    i = 0
    escape_char = "\\"
    # Check parser directives at top of file (e.g., `# escape=\``)
    while i < n and lines[i].lstrip().startswith("#"):
        em = re.match(r"^[ \t]*#[ \t]*escape[ \t]*=[ \t]*([`\\])[ \t]*$", lines[i], re.IGNORECASE)
        if em:
            escape_char = em.group(1)
            i += 1
            break
        if re.match(r"^[ \t]*#[ \t]*syntax[ \t]*=", lines[i], re.IGNORECASE):
            i += 1
            continue
        break

    had_unclosed_heredoc = False
    while i < n:
        raw = lines[i]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        start_line = i + 1
        parts: list[str] = []
        cur = stripped
        # Join line continuations using configured escape_char; Docker skips comment & blank lines inside continuations (R6-28)
        while True:
            if cur.endswith(escape_char) and i + 1 < n:
                parts.append(cur[:-1].rstrip())
                i += 1
                found_next = False
                while i < n:
                    nxt = lines[i].strip()
                    if not nxt or nxt.startswith("#"):
                        i += 1
                        continue
                    cur = nxt
                    found_next = True
                    break
                if not found_next:
                    break
            else:
                parts.append(cur)
                break
        combined = " ".join(p for p in parts if p)
        i += 1

        dm = re.match(r"^([A-Za-z]+)[ \t]+(.*)$", combined)
        if dm:
            directive = dm.group(1).upper()
            rest = dm.group(2).strip()
            instructions.append((start_line, directive, rest))
            # BuildKit heredocs are valid ONLY on RUN / COPY / ADD (R5-26)
            if directive in ("RUN", "COPY", "ADD"):
                heredocs = _extract_dockerfile_heredocs(rest)
                for delim, indented in heredocs:
                    closed = False
                    while i < n:
                        candidate = lines[i].lstrip("\t").rstrip("\r\n") if indented else lines[i].rstrip("\r\n")
                        i += 1
                        if candidate == delim:
                            closed = True
                            break
                    if not closed:
                        had_unclosed_heredoc = True
    return instructions, had_unclosed_heredoc


def _analyze_dockerfile(
    rel_path: str,
    lines: list[str],
    file_sha256: str,
    collector: _FactCollector | _RiskOnlyCollector,
) -> None:
    """Analyze Dockerfile / Containerfile for image pinning, ARG/ENV resolution, stage USER inheritance, and heredoc completeness (A-4, R5-26, R5-28, R5-35)."""
    image_refs: list[tuple[int, str, bool]] = []  # (line_no, resolved_image, is_internal_stage_ref)
    defined_stages: set[str] = set()
    stage_users_by_name: dict[str, tuple[int, str]] = {}
    stage_users_by_idx: dict[int, tuple[int, str]] = {}
    stage_count = 0
    current_stage_name: str | None = None
    current_stage_base_image: str = ""
    final_stage_users: list[tuple[int, str]] = []
    global_args: dict[str, str] = {}
    stage_args: dict[str, str] = {}
    stage_env: dict[str, str] = {}
    seen_from = False

    instructions, had_unclosed_heredoc = _iter_dockerfile_instructions(lines)
    if had_unclosed_heredoc:
        collector.add(
            domain="iac_encryption_infra",
            prefix="INF",
            control_tags=["dockerfile_parse_incomplete"],
            summary=f"Dockerfile `{rel_path}` contains an unclosed heredoc; container analysis is incomplete.",
            signal="warning",
            file_path=rel_path,
            line_start=1,
            line_end=len(lines),
            file_sha256=file_sha256,
            lines=lines,
            metadata={"reason": "unclosed_heredoc"},
        )

    stage_args_view: Mapping[str, str] = stage_args
    stage_env_view: Mapping[str, str] = ChainMap(stage_env, stage_args)
    for idx, directive, rest in instructions:
        if directive == "ARG":
            for arg_tok in rest.split():
                if "=" in arg_tok:
                    ak, av = arg_tok.split("=", 1)
                    av_raw = av.strip().strip("\"'")
                    if seen_from:
                        stage_args[ak.strip()] = _expand_dockerfile_args(av_raw, stage_args_view)
                    else:
                        global_args[ak.strip()] = _expand_dockerfile_args(av_raw, global_args)
                elif seen_from:
                    # R8-6: Redeclaring a global ARG inside a stage inherits its pre-FROM default
                    ak_bare = arg_tok.strip()
                    if ak_bare and ak_bare in global_args:
                        stage_args[ak_bare] = global_args[ak_bare]
        elif directive == "ENV":
            if "=" in rest:
                # R8-9a: Anchor identifier start to avoid O(N^2) backtracking on long non-assignment tokens
                for em in re.finditer(r'(?<![A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]*)=("[^"]*"|\'[^\']*\'|[^\s]+)', rest):
                    ek, ev = em.group(1), em.group(2).strip("\"'")
                    stage_env[ek] = _expand_dockerfile_args(ev, stage_env_view)
            else:
                ep = rest.split(None, 1)
                if len(ep) == 2:
                    stage_env[ep[0].strip()] = _expand_dockerfile_args(ep[1].strip().strip("\"'"), stage_env_view)
        elif directive == "FROM":
            seen_from = True
            stage_args = {}
            stage_env = {}
            stage_args_view = stage_args
            stage_env_view = ChainMap(stage_env, stage_args)
            final_stage_users = []
            current_stage_name = None
            tokens = rest.split()
            while tokens and tokens[0].startswith("--"):
                tokens.pop(0)
            if not tokens:
                continue
            raw_image = tokens[0]
            resolved_image = _expand_dockerfile_args(raw_image, global_args)
            current_stage_base_image = resolved_image
            is_stage_ref = resolved_image.lower() in defined_stages or (
                re.fullmatch(r"\d+", resolved_image) is not None and int(resolved_image) < stage_count
            )
            # R5-35: Inherit USER from parent stage when `FROM <prior_stage>`
            if is_stage_ref:
                inherited = stage_users_by_name.get(resolved_image.lower())
                if inherited is None and re.fullmatch(r"\d+", resolved_image):
                    inherited = stage_users_by_idx.get(int(resolved_image))
                if inherited is not None:
                    final_stage_users.append(inherited)
            image_refs.append((idx, resolved_image, is_stage_ref))
            for t_idx in range(1, len(tokens) - 1):
                if tokens[t_idx].upper() == "AS":
                    current_stage_name = tokens[t_idx + 1].lower()
                    defined_stages.add(current_stage_name)
                    if final_stage_users:
                        stage_users_by_name[current_stage_name] = final_stage_users[-1]
                    break
            if final_stage_users:
                stage_users_by_idx[stage_count] = final_stage_users[-1]
            stage_count += 1
        elif directive == "COPY":
            for m_from in re.finditer(r"(?:^|[ \t])--from=([^\s]+)", rest):
                raw_ref = m_from.group(1).strip("\"'")
                res_ref = _expand_dockerfile_args(raw_ref, stage_args_view)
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
                        res_ref = _expand_dockerfile_args(raw_ref, stage_args_view)
                        is_stage_ref = res_ref.lower() in defined_stages or (
                            re.fullmatch(r"\d+", res_ref) is not None and int(res_ref) < stage_count
                        )
                        if not is_stage_ref:
                            image_refs.append((idx, res_ref, False))
        elif directive == "USER":
            parts = rest.split()
            if parts:
                resolved_user = _expand_dockerfile_args(parts[0].strip("\"'"), stage_env_view)
                final_stage_users.append((idx, resolved_user))
                if current_stage_name is not None:
                    stage_users_by_name[current_stage_name] = (idx, resolved_user)
                if stage_count > 0:
                    stage_users_by_idx[stage_count - 1] = (idx, resolved_user)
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
                summary=f"Container base image `{image}` has a malformed `@sha256:` digest (expected 64 lowercase hex chars).",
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
        # R5-28: Require version tag to START with a numeric version (`^v?\d+(\.\d+)*`) and not a floating channel name
        has_explicit_version_tag = (
            bool(tag_part)
            and bool(_DOCKER_VERSION_TAG_RE.match(tag_part))
            and not any(tag_low == p or tag_low.startswith(p + "-") for p in _DOCKER_FLOATING_TAG_PREFIXES)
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
                summary=f"Container base image `{image}` uses floating `:latest`, a flavor/channel tag, or omits a numeric version tag/digest.",
                signal="warning",
                file_path=rel_path,
                line_start=idx,
                line_end=idx,
                file_sha256=file_sha256,
                lines=lines,
                metadata={"image": image},
            )

    if not seen_from:
        # R6-1 & R7-19: Halt AP-17/AP-18 when a Dockerfile has Dockerfile instructions without FROM (even if USER appears)
        _df_instrs = frozenset(
            {
                "RUN", "COPY", "ADD", "CMD", "ENTRYPOINT", "ENV", "ARG", "WORKDIR",
                "EXPOSE", "USER", "LABEL", "VOLUME", "STOPSIGNAL", "HEALTHCHECK", "SHELL", "ONBUILD",
            }
        )
        if any(d in _df_instrs for _, d, _ in instructions):
            collector.add(
                domain="iac_encryption_infra",
                prefix="INF",
                control_tags=["dockerfile_parse_incomplete"],
                summary=f"Dockerfile `{rel_path}` contains no evaluable FROM instruction; container analysis is incomplete.",
                signal="warning",
                file_path=rel_path,
                line_start=1,
                line_end=min(len(lines), 5) if lines else 1,
                file_sha256=file_sha256,
                lines=lines,
                metadata={"reason": "no_from_instruction"},
            )
    elif final_stage_users:
        final_idx, final_user_raw = final_stage_users[-1]
        final_user = final_user_raw.strip().strip("\"'")
        if "$" in final_user or not _DOCKER_VALID_USER_RE.fullmatch(final_user):
            collector.add(
                domain="iac_encryption_infra",
                prefix="INF",
                control_tags=["container_user_unresolved"],
                summary=(
                    f"Dockerfile final stage USER directive uses an unresolved variable (`USER {final_user}`)."
                    if "$" in final_user
                    else f"Dockerfile final stage USER directive is malformed or contains invalid characters (`USER {final_user}`)."
                ),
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
            if user_name_part in ("root", "containeradministrator") or is_uid_zero:
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="INF",
                    control_tags=["container_runs_as_root"],
                    summary=f"Dockerfile final stage USER directive runs container as root/admin (`USER {final_user}`).",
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
        # R5-35: Recognize gcr.io/distroless/*:nonroot and :debug-nonroot as non-root base images
        base_low = current_stage_base_image.split("@", 1)[0].lower()
        is_distroless_nonroot = base_low.startswith("gcr.io/distroless/") and (
            base_low.endswith(":nonroot") or base_low.endswith(":debug-nonroot")
        )
        if is_distroless_nonroot:
            collector.add(
                domain="iac_encryption_infra",
                prefix="INF",
                control_tags=["container_non_root"],
                summary=f"Dockerfile final stage uses distroless non-root image (`{current_stage_base_image}`).",
                signal="positive",
                file_path=rel_path,
                line_start=last_from_line,
                line_end=last_from_line,
                file_sha256=file_sha256,
                lines=lines,
                metadata={"user": "nonroot (distroless)"},
            )
        else:
            collector.add(
                domain="iac_encryption_infra",
                prefix="INF",
                control_tags=["container_runs_as_root"],
                summary="Dockerfile final stage has no USER directive; base image default not evaluated.",
                signal="risk",
                file_path=rel_path,
                line_start=last_from_line,
                line_end=len(lines),
                file_sha256=file_sha256,
                lines=lines,
                metadata={"user": "unspecified"},
            )


_HCL_HEREDOC_RE = re.compile(r"<<(-)?([A-Za-z_][A-Za-z0-9_-]*)[ \t]*\r?\n")


def _split_lines_strict(text: str) -> list[str]:
    """Split text strictly on CR/LF line endings (do not split on Unicode U+2028/U+2029 or form-feed U+000C)."""
    if not text:
        return []
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    if normalized.endswith("\n"):
        normalized = normalized[:-1]
    return normalized.split("\n")


def _tf_dir_key(rel_path: str) -> str:
    """Return directory key for a Terraform file path."""
    return rel_path.rsplit("/", 1)[0] if "/" in rel_path else ""


def _normalize_tf_bucket_ref(raw_ref: str) -> str:
    """Normalize S3 bucket Terraform references: strip dynamic `[each.key]`/`[each.value]`/`[count.index]`, preserve literal indexes (R10-12, R11-5)."""
    cleaned = raw_ref.strip()
    if cleaned.startswith('"') and cleaned.endswith('"') and len(cleaned) >= 2:
        return cleaned
    return re.sub(r"\[\s*(?:each\.key|each\.value|count\.index)\s*\]", "", cleaned)


def _resolve_tf_s3_bucket_ref(top_attrs: dict[str, str]) -> str:
    """R9-4 & R10-12: Resolve S3 config `bucket` reference, including `for_each = aws_s3_bucket.<N>` + `each.value.{id,bucket,arn}`."""
    raw_bucket = top_attrs.get("bucket", "").strip()
    each_m = re.fullmatch(r"each\.value\.(id|bucket|arn)", raw_bucket)
    if each_m:
        raw_fe = top_attrs.get("for_each", "").strip()
        fe_m = re.fullmatch(r"aws_s3_bucket\.([A-Za-z_][A-Za-z0-9_-]*)", raw_fe)
        if fe_m:
            return f"aws_s3_bucket.{fe_m.group(1)}.{each_m.group(1)}"
    return _normalize_tf_bucket_ref(raw_bucket)


def _extract_static_and_dynamic_hcl_blocks(body: str, block_keyword: str) -> tuple[list[str], bool]:
    """R9-6 & R10-8: Extract static `<kw> { ... }` and linear-time `dynamic "<kw>" { ... content { ... } }` blocks.

    Returns (blocks, had_unresolved_dynamic). Scans forward once and stops immediately on an unclosed dynamic block.
    """
    blocks = _extract_nested_hcl_blocks(body, block_keyword)
    had_unres = False
    dyn_pat = re.compile(rf'\bdynamic[ \t]+"{re.escape(block_keyword)}"[ \t]*\{{')
    search_pos = 0
    blen = len(body)
    while search_pos < blen:
        dm = dyn_pat.search(body, search_pos)
        if not dm:
            break
        end_idx, unclosed = _scan_hcl_block_end_checked(body, dm.end() - 1)
        if unclosed:
            had_unres = True
            break
        dyn_body = body[dm.end() : max(dm.end(), end_idx - 1)]
        content_blocks = _extract_nested_hcl_blocks(dyn_body, "content")
        if not content_blocks:
            had_unres = True
        else:
            blocks.extend(content_blocks)
        search_pos = end_idx
    return blocks, had_unres


def _eval_tf_bool_attr(raw_val: str | None, var_defaults: dict[str, str] | None) -> str:
    """R10-9: Evaluate a Terraform boolean attribute (bare/quoted/var default) -> 'missing'|'true'|'false'|'unresolved'."""
    if raw_val is None:
        return "missing"
    s = raw_val.strip()
    if not s:
        return "unresolved"
    unq = s[1:-1].strip().lower() if re.fullmatch(r'"[^"$]*"', s) else s.lower()
    if unq == "true":
        return "true"
    if unq == "false":
        return "false"
    vm = re.fullmatch(r"var\.([A-Za-z_][A-Za-z0-9_-]*)", s)
    if vm and var_defaults is not None:
        dv = var_defaults.get(vm.group(1))
        if dv is not None:
            ds = dv.strip()
            dunq = ds[1:-1].strip().lower() if re.fullmatch(r'"[^"$]*"', ds) else ds.lower()
            if dunq == "true":
                return "true"
            if dunq == "false":
                return "false"
    return "unresolved"


def _is_unmatchable_s3_bucket_expr(norm_ref: str) -> bool:
    """R9-4: True when an S3 `bucket` reference is an indirect expression (local/var/each/function/interpolation)
    rather than an explicit external `data.aws_s3_bucket.*`, `module.*`, `aws_s3_bucket.*`, or plain literal name."""
    s = norm_ref.strip()
    if not s:
        return False
    if re.fullmatch(r'"[^"$]+"', s):
        return False
    if re.fullmatch(r"(?:data\.)?aws_s3_bucket\.[A-Za-z_][A-Za-z0-9_-]*\.(?:id|bucket|arn)", s):
        return False
    if re.fullmatch(r"module\.[A-Za-z_][A-Za-z0-9_-]*\.[A-Za-z_][A-Za-z0-9_.-]*", s):
        return False
    return True


def _strip_hcl_comments(text: str) -> tuple[str, bool, bool]:
    """Strip HCL #, //, and /* ... */ comments outside quoted strings, ${...} interpolations, and heredocs.

    Returns (clean_text, had_unclosed_block_comment, had_unclosed_heredoc). Preserves line numbers.
    """
    out: list[str] = []
    i = 0
    n = len(text)
    unclosed_comment = False
    unclosed_heredoc = False

    while i < n:
        ch = text[i]

        # Heredoc <<EOF or <<-EOF: copy verbatim until closing delimiter line (R5-27: strip whitespace on both)
        if ch == "<" and i + 1 < n and text[i + 1] == "<":
            hm = _HCL_HEREDOC_RE.match(text, i)
            if hm:
                delim = hm.group(2)
                out.append(hm.group(0))
                i = hm.end()
                closed_hd = False
                while i < n:
                    nl = text.find("\n", i)
                    if nl == -1:
                        line = text[i:]
                        i = n
                    else:
                        line = text[i : nl + 1]
                        i = nl + 1
                    out.append(line)
                    if line.strip() == delim:
                        closed_hd = True
                        break
                if not closed_hd:
                    unclosed_heredoc = True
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

    return "".join(out), unclosed_comment, unclosed_heredoc


_MAX_HCL_BRACE_DEPTH = 200


def _scan_hcl_block_end_checked(text: str, open_brace_idx: int) -> tuple[int, bool]:
    """Return (index right after matching `}`, had_unclosed_or_too_deep_brace), ignoring strings and heredocs (R7-18)."""
    n = len(text)
    i = open_brace_idx + 1
    depth = 1
    while i < n and depth > 0:
        ch = text[i]
        if ch == "<" and i + 1 < n and text[i + 1] == "<":
            hm = _HCL_HEREDOC_RE.match(text, i)
            if hm:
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
                    if line.strip() == delim:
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
            if depth > _MAX_HCL_BRACE_DEPTH:
                return n, True
        elif ch == "}":
            depth -= 1
        i += 1
    return i, depth > 0


def _scan_hcl_block_end(text: str, open_brace_idx: int) -> int:
    """Return index right after the matching `}` for `{` at open_brace_idx, ignoring strings and heredocs."""
    end_idx, _ = _scan_hcl_block_end_checked(text, open_brace_idx)
    return end_idx


def _extract_nested_hcl_blocks(body: str, block_keyword: str) -> list[str]:
    """Extract nested HCL sub-blocks such as `ingress { ... }` from a comment-stripped body (string/heredoc-aware)."""
    results: list[str] = []
    pat = re.compile(rf"\b{re.escape(block_keyword)}[ \t]*\{{")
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
    """Extract depth-0 attribute assignments (`key = value`) inside an HCL block body (ignoring nested blocks/tags/heredocs).

    R9-5: Accumulates multi-line balanced `[...]`, `{...}`, `(...)`, and heredoc values so multi-line
    module arguments and variable defaults are captured in full.
    """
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
    paren_depth = 0
    in_heredoc = False
    heredoc_delim = ""
    pending_key: str | None = None
    pending_chunks: list[str] = []

    while i < n:
        nl = inner.find("\n", i)
        if nl == -1:
            raw_line = inner[i:]
            i = n
        else:
            raw_line = inner[i:nl]
            i = nl + 1

        if in_heredoc:
            if pending_key is not None:
                pending_chunks.append(raw_line)
            if raw_line.strip() == heredoc_delim:
                in_heredoc = False
                if pending_key is not None and depth == 0 and bracket_depth == 0 and paren_depth == 0:
                    attrs[pending_key] = "\n".join(pending_chunks).strip()
                    pending_key = None
                    pending_chunks = []
            continue

        stripped = raw_line.strip()
        started_attr = False
        if pending_key is None and depth == 0 and bracket_depth == 0 and paren_depth == 0 and stripped:
            am = re.match(r'^"?([A-Za-z_][A-Za-z0-9_-]*)"?[ \t]*=(?!=)[ \t]*(.+)$', stripped)
            if am:
                pending_key = am.group(1)
                pending_chunks = [am.group(2).strip()]
                started_attr = True
        elif pending_key is not None:
            pending_chunks.append(raw_line)

        # Advance brace/bracket/paren/heredoc depth across this line (ignoring strings)
        j = 0
        ln_len = len(raw_line)
        while j < ln_len:
            ch = raw_line[j]
            if ch == "<" and j + 1 < ln_len and raw_line[j + 1] == "<":
                hm = re.match(r"<<(-)?([A-Za-z_][A-Za-z0-9_-]*)[ \t]*\r?$", raw_line[j:])
                if hm:
                    in_heredoc = True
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
            elif ch == "(":
                paren_depth += 1
            elif ch == ")":
                paren_depth = max(0, paren_depth - 1)
            j += 1

        if pending_key is not None and not in_heredoc and depth == 0 and bracket_depth == 0 and paren_depth == 0:
            attrs[pending_key] = "\n".join(pending_chunks).strip()
            pending_key = None
            pending_chunks = []
        elif not started_attr and pending_key is None:
            pass

    if pending_key is not None:
        attrs[pending_key] = "\n".join(pending_chunks).strip()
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

_TF_VPC_CIDR_REF_RE = re.compile(
    r"^(?:data\.)?aws_(?:vpc|subnet)\.[A-Za-z_][A-Za-z0-9_-]*\.cidr_block$"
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


def _split_hcl_list_items(raw_list: str) -> list[str]:
    """Split top-level comma-separated elements inside `[ ... ]`."""
    inner = raw_list.strip()
    if not (inner.startswith("[") and inner.endswith("]")):
        return []
    inner = inner[1:-1].strip()
    if not inner:
        return []
    items: list[str] = []
    cur: list[str] = []
    in_str = False
    depth = 0
    i = 0
    while i < len(inner):
        ch = inner[i]
        if in_str:
            cur.append(ch)
            if ch == "\\" and i + 1 < len(inner):
                cur.append(inner[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
                cur.append(ch)
            elif ch in "([{":
                depth += 1
                cur.append(ch)
            elif ch in ")]}":
                depth = max(0, depth - 1)
                cur.append(ch)
            elif ch == "," and depth == 0:
                tok = "".join(cur).strip()
                if tok:
                    items.append(tok)
                cur = []
            else:
                cur.append(ch)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        items.append(tail)
    return items


def _resolve_cidr_expr(
    expr: str,
    var_defaults: dict[str, str] | None,
) -> tuple[str, list[str], bool]:
    """Resolve one CIDR expression element into ('ok', cidrs, used_var_default) or ('unresolved', [], False)."""
    s = expr.strip()
    sm = re.fullmatch(r'"([^"$]+)"', s)
    if sm:
        return "ok", [sm.group(1)], False
    if _TF_VPC_CIDR_REF_RE.fullmatch(s):
        # Private VPC/subnet CIDR block reference (R5-37)
        return "ok", [], False
    vm = re.fullmatch(r"var\.([A-Za-z_][A-Za-z0-9_-]*)", s)
    if vm and var_defaults is not None:
        dv = var_defaults.get(vm.group(1))
        if dv is not None:
            dv_s = dv.strip()
            dsm = re.fullmatch(r'"([^"$]+)"', dv_s)
            if dsm:
                return "ok", [dsm.group(1)], True
            if dv_s.startswith("[") and dv_s.endswith("]"):
                resolved_c: list[str] = []
                for sub_item in _split_hcl_list_items(dv_s):
                    sub_m = re.fullmatch(r'"([^"$]+)"', sub_item)
                    if not sub_m:
                        return "unresolved", [], False
                    resolved_c.append(sub_m.group(1))
                return "ok", resolved_c, True
    return "unresolved", [], False


def _parse_cidrs_and_check_open(
    rule_body: str,
    var_defaults: dict[str, str] | None = None,
) -> tuple[str, list[str], bool]:
    """Parse literal/VPC-ref/var-default CIDR attributes (`cidr_blocks`, `ipv6_cidr_blocks`, `cidr_ipv4`, `cidr_ipv6`).

    Returns (status, open_cidrs, used_var_default) where status is 'ok', 'open', or 'unresolved'.
    Uses stdlib `ipaddress`: any prefixlen < 8 (e.g. 0.0.0.0/0, 0.0.0.0/1, 128.0.0.0/1, ::/0, 0::/0) is treated as open.
    """
    cidr_strings: list[str] = []
    used_var_default = False
    for attr in ("cidr_blocks", "ipv6_cidr_blocks"):
        for m in re.finditer(rf"\b{attr}[ \t]*=[ \t]*", rule_body):
            rest_idx = m.end()
            if rest_idx >= len(rule_body):
                return "unresolved", [], False
            if rule_body[rest_idx] == "[":
                raw_list, closed = _extract_hcl_list_value(rule_body, rest_idx)
                if not closed:
                    return "unresolved", [], False
                for elem in _split_hcl_list_items(raw_list):
                    st, c_list, uvd = _resolve_cidr_expr(elem, var_defaults)
                    if st != "ok":
                        return "unresolved", [], False
                    if uvd:
                        used_var_default = True
                    cidr_strings.extend(c_list)
            else:
                nl = rule_body.find("\n", rest_idx)
                line_val = rule_body[rest_idx : len(rule_body) if nl == -1 else nl].strip()
                st, c_list, uvd = _resolve_cidr_expr(line_val, var_defaults)
                if st != "ok":
                    return "unresolved", [], False
                if uvd:
                    used_var_default = True
                cidr_strings.extend(c_list)

    for attr in ("cidr_ipv4", "cidr_ipv6"):
        for m in re.finditer(rf"\b{attr}[ \t]*=[ \t]*([^\n]+)", rule_body):
            val = m.group(1).strip()
            st, c_list, uvd = _resolve_cidr_expr(val, var_defaults)
            if st != "ok":
                return "unresolved", [], False
            if uvd:
                used_var_default = True
            cidr_strings.extend(c_list)

    open_cidrs: list[str] = []
    for raw_c in cidr_strings:
        try:
            net = ipaddress.ip_network(raw_c.strip(), strict=False)
        except ValueError:
            return "unresolved", [], False
        if net.prefixlen < 8:
            open_cidrs.append(str(net))

    return ("open", open_cidrs, used_var_default) if open_cidrs else ("ok", [], used_var_default)


def _inspect_ingress_rule(
    rule_body: str,
    var_defaults: dict[str, str] | None = None,
) -> tuple[str, str, bool]:
    """Classify a comment-stripped ingress block as ('risk'|'unresolved'|'non_web_open'|'ok', detail, used_var_default)."""
    cidr_status, open_cidrs, used_var_default = _parse_cidrs_and_check_open(rule_body, var_defaults)
    if cidr_status == "unresolved":
        return "unresolved", "non-literal or invalid CIDR", used_var_default

    for attr in ("from_port", "to_port"):
        for m in re.finditer(rf"\b{attr}[ \t]*=[ \t]*([^\n]+)", rule_body):
            val = m.group(1).strip()
            if not re.fullmatch(r'"?-?\d+"?', val):
                return "unresolved", f"non-literal {attr}", used_var_default

    for attr in ("protocol", "ip_protocol"):
        for m in re.finditer(rf"\b{attr}[ \t]*=[ \t]*([^\n]+)", rule_body):
            val = m.group(1).strip()
            if not re.fullmatch(r'(?:"[^"$]*"|-?\d+)', val):
                return "unresolved", f"non-literal {attr}", used_var_default

    if cidr_status != "open":
        return "ok", "", used_var_default

    is_admin_open, admin_detail = _is_ingress_rule_open_to_admin(rule_body, assume_open_cidr=True)
    if is_admin_open:
        return "risk", f"{admin_detail} ({', '.join(open_cidrs[:2])})", used_var_default

    # R10-13: Open ICMP / ICMPv6 gets a dedicated status rather than "non-web port -1"
    proto_icmp_m = re.search(
        r'\b(?:protocol|ip_protocol)[ \t]*=[ \t]*"?(icmpv6|icmp|1|58)"?(?![A-Za-z0-9_-])',
        rule_body,
        re.IGNORECASE,
    )
    if proto_icmp_m:
        return "icmp_open", f"ICMP ({proto_icmp_m.group(1).lower()})", used_var_default

    from_m = re.search(r'\bfrom_port[ \t]*=[ \t]*"?(-?\d+)"?', rule_body)
    to_m = re.search(r'\bto_port[ \t]*=[ \t]*"?(-?\d+)"?', rule_body)
    if from_m and to_m:
        fp, tp = int(from_m.group(1)), int(to_m.group(1))
        lo, hi = (fp, tp) if fp <= tp else (tp, fp)
        if not ((lo == 80 and hi == 80) or (lo == 443 and hi == 443)):
            return "non_web_open", f"port(s) {lo}-{hi}" if lo != hi else f"port {lo}", used_var_default
        return "ok", "", used_var_default
    if from_m or to_m:
        single = int((from_m or to_m).group(1))  # type: ignore[union-attr]
        if single not in (80, 443):
            return "non_web_open", f"port {single}", used_var_default
        return "ok", "", used_var_default
    return "unresolved", "open CIDR with unspecified ports", used_var_default


def _is_ingress_rule_open_to_admin(rule_body: str, *, assume_open_cidr: bool = False) -> tuple[bool, str]:
    """Check whether a comment-stripped ingress rule exposes admin/DB ports or all traffic to an open CIDR."""
    if not assume_open_cidr:
        cidr_status, _, _ = _parse_cidrs_and_check_open(rule_body)
        if cidr_status != "open":
            return False, ""
    proto_m = re.search(r'\b(?:protocol|ip_protocol)[ \t]*=[ \t]*"?(-1|all|[A-Za-z0-9_-]+)"?', rule_body, re.IGNORECASE)
    proto = proto_m.group(1).strip().lower() if proto_m else ""
    if proto in ("-1", "all"):
        return True, "all protocols/ports (-1)"
    from_m = re.search(r'\bfrom_port[ \t]*=[ \t]*"?(-?\d+)"?', rule_body)
    to_m = re.search(r'\bto_port[ \t]*=[ \t]*"?(-?\d+)"?', rule_body)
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


def _find_tf_blocks(clean_text: str) -> tuple[list[tuple[str, str, str, int, int, str]], bool]:
    """Linear-time, string/heredoc-aware Terraform HCL block splitter.

    Returns (blocks, had_unclosed_brace). Advances across ALL top-level HCL blocks (R5-39) so
    heredocs inside `output`, `locals`, etc. are never misread as `resource` blocks.
    """
    blocks: list[tuple[str, str, str, int, int, str]] = []
    res_header_re = re.compile(
        r'^[ \t]*resource[ \t]+(?:"([^"]+)"|([A-Za-z_][A-Za-z0-9_-]*))[ \t]+(?:"([^"]+)"|([A-Za-z_][A-Za-z0-9_-]*))[ \t]*\{'
    )
    data_header_re = re.compile(
        r'^[ \t]*data[ \t]+(?:"([^"]+)"|([A-Za-z_][A-Za-z0-9_-]*))[ \t]+(?:"([^"]+)"|([A-Za-z_][A-Za-z0-9_-]*))[ \t]*\{'
    )
    mod_header_re = re.compile(r'^[ \t]*module[ \t]+(?:"([^"]+)"|([A-Za-z_][A-Za-z0-9_-]*))[ \t]*\{')
    var_header_re = re.compile(r'^[ \t]*variable[ \t]+(?:"([^"]+)"|([A-Za-z_][A-Za-z0-9_-]*))[ \t]*\{')
    other_block_re = re.compile(
        r'^[ \t]*[A-Za-z_][A-Za-z0-9_-]*(?:[ \t]+(?:"[^"]*"|[A-Za-z_][A-Za-z0-9_-]*))*[ \t]*\{'
    )

    pos = 0
    n = len(clean_text)
    line_no = 1
    had_unclosed_brace = False
    while pos < n:
        nl = clean_text.find("\n", pos)
        line_end = n if nl == -1 else nl
        line_slice = clean_text[pos:line_end]

        rm = res_header_re.match(line_slice)
        dm = None if rm else data_header_re.match(line_slice)
        mm = None if (rm or dm) else mod_header_re.match(line_slice)
        vm = None if (rm or dm or mm) else var_header_re.match(line_slice)
        om = None if (rm or dm or mm or vm) else other_block_re.match(line_slice)
        active_m = rm or dm or mm or vm or om
        if active_m:
            brace_idx = pos + active_m.end() - 1
            end_idx, unclosed = _scan_hcl_block_end_checked(clean_text, brace_idx)
            if unclosed:
                had_unclosed_brace = True
            body = clean_text[pos:end_idx]
            start_line = line_no
            end_line = start_line + body.count("\n")
            if rm:
                res_type = rm.group(1) or rm.group(2) or ""
                res_name = rm.group(3) or rm.group(4) or ""
                blocks.append(("resource", res_type, res_name, start_line, end_line, body))
            elif dm:
                data_type = dm.group(1) or dm.group(2) or ""
                data_name = dm.group(3) or dm.group(4) or ""
                blocks.append(("data", data_type, data_name, start_line, end_line, body))
            elif mm:
                mod_name = mm.group(1) or mm.group(2) or ""
                blocks.append(("module", "module", mod_name, start_line, end_line, body))
            elif vm:
                var_name = vm.group(1) or vm.group(2) or ""
                blocks.append(("variable", "variable", var_name, start_line, end_line, body))
            # `om` (output/locals/provider/terraform/...) is intentionally skipped in full!
            line_no = end_line
            if end_idx < n and clean_text[end_idx] == "\n":
                line_no += 1
                pos = end_idx + 1
            else:
                pos = end_idx
        else:
            # Check for unmatched closing brace at top level
            if "}" in line_slice and "{" not in line_slice:
                had_unclosed_brace = True
            pos = line_end + 1 if nl != -1 else n
            line_no += 1
    return blocks, had_unclosed_brace


def _has_secure_transport_deny_statement(body: str) -> bool:
    """A-3, R5-34, R7-18: Linear-time check requiring Effect=Deny AND aws:SecureTransport=false within the SAME IAM statement."""
    if "aws:securetransport" not in body.lower():
        return False

    # 1. Check HCL `statement { ... }` blocks (aws_iam_policy_document)
    for stmt in _extract_nested_hcl_blocks(body, "statement"):
        if not re.search(r'\beffect[ \t]*=[ \t]*"Deny"', stmt, re.IGNORECASE):
            continue
        cond_blocks = _extract_nested_hcl_blocks(stmt, "condition")
        if cond_blocks:
            for cb in cond_blocks:
                if not re.search(r'\bvariable[ \t]*=[ \t]*"aws:SecureTransport"', cb, re.IGNORECASE):
                    continue
                # R8-9b & R9-7: Strictly linear scan for `values = [...]` advancing past each `]`
                val_pat = re.compile(r"\bvalues[ \t]*=[ \t]*\[", re.IGNORECASE)
                vpos = 0
                cb_len = len(cb)
                while vpos < cb_len:
                    vm = val_pat.search(cb, vpos)
                    if not vm:
                        break
                    close_idx = cb.find("]", vm.end())
                    if close_idx == -1:
                        break
                    if re.search(r'(?:"false"|false)(?![A-Za-z0-9_])', cb[vm.end() : close_idx], re.IGNORECASE):
                        return True
                    vpos = close_idx + 1
        elif "aws:SecureTransport" in stmt and re.search(r'(?:"false"|false)(?![A-Za-z0-9_])', stmt, re.IGNORECASE):
            return True

    # 2. Linear O(N) stack pass for JSON / jsonencode(...) statement objects `{ ... }`
    brace_stack: list[int] = []
    stmt_re = re.compile(r'(?:"Statement"|\bStatement)\s*[:=]')
    eff_re = re.compile(r'(?:"Effect"|\bEffect)[ \t]*[:=][ \t]*"Deny"', re.IGNORECASE)
    cond_re = re.compile(r'(?:"Condition"|\bCondition)[ \t]*[:=]', re.IGNORECASE)
    st_re = re.compile(
        r'(?:"aws:SecureTransport"|\baws:SecureTransport)[ \t]*[:=][ \t]*(?:"false"|false)(?![A-Za-z0-9_])',
        re.IGNORECASE,
    )
    i = 0
    n = len(body)
    while i < n:
        ch = body[i]
        if ch == "<" and i + 1 < n and body[i + 1] == "<":
            hm = _HCL_HEREDOC_RE.match(body, i)
            if hm:
                # Heredoc body itself may hold a JSON policy; advance past header line only
                i = hm.end()
                continue
        if ch == '"':
            i += 1
            while i < n:
                c = body[i]
                if c == "\\" and i + 1 < n:
                    i += 2
                    continue
                if c == '"':
                    i += 1
                    break
                i += 1
            continue
        if ch == "{":
            if len(brace_stack) >= _MAX_HCL_BRACE_DEPTH:
                return False
            brace_stack.append(i)
        elif ch == "}" and brace_stack:
            s_idx = brace_stack.pop()
            chunk = body[s_idx : i + 1]
            if (
                "aws:securetransport" in chunk.lower()
                and not stmt_re.search(chunk)
                and eff_re.search(chunk)
                and cond_re.search(chunk)
                and st_re.search(chunk)
            ):
                return True
        i += 1
    return False


def _is_non_empty_kms_ref(val: str | None) -> bool:
    if val is None:
        return False
    s = val.strip()
    if not s or s.lower() == "null" or s in ('""', "''"):
        return False
    return True


_TF_MODULE_META_ARGS: frozenset[str] = frozenset(
    {"source", "version", "count", "for_each", "providers", "depends_on"}
)
_HCL_ATTR_NAME_RE = re.compile(r'([A-Za-z_][A-Za-z0-9_-]*)[ \t]*=(?!=)')


def _extract_hcl_attr_names_in_body(body: str) -> set[str]:
    """Extract top-level assigned attribute names inside an HCL block in linear O(N) time (R7-18)."""
    open_idx = body.find("{")
    close_idx = body.rfind("}")
    inner = body[open_idx + 1 : close_idx if close_idx > open_idx else len(body)] if open_idx != -1 else body
    names: set[str] = set()
    i = 0
    n = len(inner)
    depth = 0
    bracket_depth = 0
    in_str = False
    while i < n:
        ch = inner[i]
        if in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            i += 1
            continue
        if ch == "{":
            depth += 1
            i += 1
            continue
        if ch == "}":
            depth = max(0, depth - 1)
            i += 1
            continue
        if ch == "[":
            bracket_depth += 1
            i += 1
            continue
        if ch == "]":
            bracket_depth = max(0, bracket_depth - 1)
            i += 1
            continue
        if depth == 0 and bracket_depth == 0 and (ch.isalpha() or ch == "_"):
            if i == 0 or not (inner[i - 1].isalnum() or inner[i - 1] in ("_", "-", ".")):
                am = _HCL_ATTR_NAME_RE.match(inner, i)
                if am:
                    names.add(am.group(1))
                    i = am.end()
                    continue
        i += 1
    return names


def _extract_tfvars_var_names(clean_text: str) -> tuple[set[str], bool]:
    """Linear O(N) depth-0 variable assignment extractor for `*.tfvars` files (R7-13, R7-18).

    Unlike block bodies, `.tfvars` files have no outer `{ ... }`; maps like `tags = { ... }`
    appear at depth 1 and must NOT hide depth-0 assignments before or after them.
    Returns (var_names, had_unclosed_structure).
    """
    names: set[str] = set()
    i = 0
    n = len(clean_text)
    brace_depth = 0
    bracket_depth = 0
    paren_depth = 0
    in_str = False
    had_error = False
    while i < n:
        ch = clean_text[i]
        if in_str:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == "<" and i + 1 < n and clean_text[i + 1] == "<":
            hm = _HCL_HEREDOC_RE.match(clean_text, i)
            if hm:
                delim = hm.group(2)
                i = hm.end()
                closed_h = False
                while i < n:
                    nl = clean_text.find("\n", i)
                    if nl == -1:
                        ln = clean_text[i:]
                        i = n
                    else:
                        ln = clean_text[i:nl]
                        i = nl + 1
                    if ln.strip() == delim:
                        closed_h = True
                        break
                if not closed_h:
                    had_error = True
                continue
        if ch == '"':
            in_str = True
            i += 1
            continue
        if ch == "{":
            brace_depth += 1
            i += 1
            continue
        if ch == "}":
            if brace_depth == 0:
                had_error = True
            else:
                brace_depth -= 1
            i += 1
            continue
        if ch == "[":
            bracket_depth += 1
            i += 1
            continue
        if ch == "]":
            if bracket_depth == 0:
                had_error = True
            else:
                bracket_depth -= 1
            i += 1
            continue
        if ch == "(":
            paren_depth += 1
            i += 1
            continue
        if ch == ")":
            if paren_depth == 0:
                had_error = True
            else:
                paren_depth -= 1
            i += 1
            continue
        if brace_depth == 0 and bracket_depth == 0 and paren_depth == 0 and (ch.isalpha() or ch == "_"):
            if i == 0 or not (clean_text[i - 1].isalnum() or clean_text[i - 1] in ("_", "-", ".")):
                am = _HCL_ATTR_NAME_RE.match(clean_text, i)
                if am:
                    names.add(am.group(1))
                    i = am.end()
                    continue
        i += 1
    if in_str or brace_depth != 0 or bracket_depth != 0 or paren_depth != 0:
        had_error = True
    return names, had_error


def _precollect_terraform_context(
    rel_path: str,
    lines: list[str],
    tf_repo_state: dict[str, Any],
) -> None:
    """First pass over production .tf files to collect same-directory variable defaults, IAM policy docs, GWLB names, and local module var overrides (R6-26, R7-15)."""
    clean_text, _, _ = _strip_hcl_comments("\n".join(lines))
    blocks, _ = _find_tf_blocks(clean_text)
    dir_key = _tf_dir_key(rel_path)
    dir_vars = tf_repo_state["var_defaults"].setdefault(dir_key, {})
    for kind, res_type, res_name, _, _, body in blocks:
        if kind == "variable":
            v_attrs = _extract_top_level_hcl_attrs(body)
            if "default" in v_attrs:
                dir_vars[res_name] = v_attrs["default"]
        elif kind == "resource" and res_type in ("aws_lb", "aws_alb"):
            lb_attrs = _extract_top_level_hcl_attrs(body)
            raw_lbt = lb_attrs.get("load_balancer_type")
            if res_type == "aws_alb":
                lbt = "application"
            elif raw_lbt is None:
                lbt = "application"
            else:
                lbt_m = re.fullmatch(r'"([^"$]+)"', raw_lbt.strip())
                lbt = lbt_m.group(1).strip().lower() if lbt_m else "unknown"
            tf_repo_state.setdefault("lb_types", {})[(dir_key, res_name)] = lbt
            if lbt == "gateway":
                tf_repo_state.setdefault("gwlb_names", set()).add((dir_key, res_name))
        elif kind == "data" and res_type == "aws_iam_policy_document":
            if _has_secure_transport_deny_statement(body):
                tf_repo_state["secure_transport_policy_docs"].add((dir_key, res_name))
        elif kind == "module":
            src_m = re.search(r'\bsource[ \t]*=[ \t]*"([^"$]+)"', body)
            if src_m:
                src_val = src_m.group(1).strip()
                if src_val.startswith(("./", "../")):
                    raw_joined = posixpath.join(dir_key, src_val) if dir_key else src_val
                    target_dir = posixpath.normpath(raw_joined).strip("/")
                    if target_dir == ".":
                        target_dir = ""
                    passed_vars = _extract_hcl_attr_names_in_body(body) - _TF_MODULE_META_ARGS
                    if passed_vars:
                        tf_repo_state["overridden_vars_by_dir"].setdefault(target_dir, set()).update(passed_vars)


def _analyze_terraform_file(
    rel_path: str,
    lines: list[str],
    file_sha256: str,
    collector: _FactCollector | _RiskOnlyCollector,
    *,
    tf_repo_state: dict[str, Any] | None = None,
) -> None:
    """Analyze Terraform HCL files (after comment stripping) for KMS, encryption, TLS, logs, backups, SGs."""
    clean_text, had_unclosed_comment, had_unclosed_heredoc = _strip_hcl_comments("\n".join(lines))
    blocks, had_unclosed_brace = _find_tf_blocks(clean_text)

    if had_unclosed_comment or had_unclosed_heredoc or had_unclosed_brace:
        reasons = []
        if had_unclosed_comment:
            reasons.append("unclosed `/*` block comment")
        if had_unclosed_heredoc:
            reasons.append("unclosed heredoc")
        if had_unclosed_brace:
            reasons.append("unbalanced braces")
        collector.add(
            domain="iac_encryption_infra",
            prefix="IAC",
            control_tags=["terraform_parse_incomplete"],
            summary=f"Incomplete Terraform HCL syntax ({', '.join(reasons)}) in `{rel_path}`; Terraform IaC analysis is incomplete.",
            signal="warning",
            file_path=rel_path,
            line_start=1,
            line_end=len(lines),
            file_sha256=file_sha256,
            lines=lines,
            metadata={"reasons": reasons},
            context=0,
        )

    dir_key = _tf_dir_key(rel_path)
    var_defaults: dict[str, str] = {}
    if tf_repo_state is not None:
        var_defaults.update(tf_repo_state["var_defaults"].get(dir_key, {}))
    # Also include variables declared in this same file (e.g., if non-prod or standalone call)
    for kind, _, vname, _, _, body in blocks:
        if kind == "variable":
            v_attrs = _extract_top_level_hcl_attrs(body)
            if "default" in v_attrs and vname not in var_defaults:
                var_defaults[vname] = v_attrs["default"]
    # R6-26 & R7-13: Invalidate variable defaults overridden in *.tfvars / *.tfvars.json or local module calls (or if tfvars failed parsing)
    if tf_repo_state is not None:
        if tf_repo_state.get("tfvars_parse_failed"):
            var_defaults.clear()
        else:
            overridden_vars = set(tf_repo_state.get("overridden_vars_global", set()))
            overridden_vars.update(tf_repo_state.get("overridden_vars_by_dir", {}).get(dir_key, set()))
            for ov in overridden_vars:
                var_defaults.pop(ov, None)

    _hcl_sg_port_cidr_key_re = re.compile(
        r'(?:"|\b)(?:from_port|to_port|port|protocol|cidr|cidr_blocks|ipv6_cidr_blocks)(?:"|\b)[ \t]*[:=]'
    )
    _hcl_sg_rule_key_re = re.compile(
        r'(?:"|\b)(?:from_port|to_port|cidr_blocks|ipv6_cidr_blocks|cidr)(?:"|\b)[ \t]*[:=]'
    )
    _hcl_ipv4_cidr_re = re.compile(r'"[ \t]*\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}[ \t]*"')
    _hcl_ipv6_cidr_cand_re = re.compile(r'"[ \t]*[0-9A-Fa-f:]{2,45}/\d{1,3}[ \t]*"')
    _hcl_world_cidr_re = re.compile(r'"[ \t]*(?:0\.0\.0\.0/0|::/0)[ \t]*"')

    def _has_hcl_cidr_literal(val: str) -> bool:
        """R11-3: Linear-time CIDR literal check (IPv4 or IPv6 with >= 2 colons)."""
        if _hcl_ipv4_cidr_re.search(val):
            return True
        if ":" in val and "/" in val:
            for m6 in _hcl_ipv6_cidr_cand_re.finditer(val):
                if m6.group(0).count(":") >= 2:
                    return True
        return False

    def _is_host_path_only_ingress_rules(val: str) -> bool:
        """R11-6: True iff an `ingress*rule*` list/map consists only of `{ ... }` maps with `host`/`path` routing keys."""
        inner = val.strip()
        if inner.startswith("[") and inner.endswith("]"):
            inner = inner[1:-1].strip()
        if not inner or not inner.startswith("{"):
            return False
        # Verify every top-level element is a `{ ... }` block (no bare rule-name strings like `"ssh-tcp"`)
        i_p = 0
        n_p = len(inner)
        found_map = False
        while i_p < n_p:
            while i_p < n_p and inner[i_p] in " \t\r\n,":
                i_p += 1
            if i_p >= n_p:
                break
            if inner[i_p] != "{":
                return False
            end_b, uncl = _scan_hcl_block_end_checked(inner, i_p)
            if uncl:
                return False
            blk_attrs = _extract_top_level_hcl_attrs(inner[i_p : end_b + 1])
            if not blk_attrs or not all(ak.lower() in ("host", "hosts", "path", "paths", "path_type", "tls", "backend", "service", "service_name") for ak in blk_attrs):
                return False
            found_map = True
            i_p = end_b + 1
        return found_map

    def _classify_tf_module_network(mod_name: str, mod_body: str, mod_attrs: dict[str, str]) -> tuple[str, str]:
        """R7-20, R8-5, R8-7, R9-5, R9-8, R10-11: Classify module as ('sg'|'port_cidr'|'world_cidr'|'none', detail_key).

        - 'sg' ("creates or configures security groups"): ONLY when source/name/arg contains security_group/sg,
          arg starts with `ingress_with_`, `create_security_group = true`, nested `ingress { }` block, or
          `ingress*` arg explicitly specifies CIDR/SG-rule keys (`cidr`, `from_port`, `to_port`, `cidr_blocks`).
        - 'port_cidr' ("port/CIDR rule arguments in `<key>`"): non-SG module passing port/CIDR rule structures
          (e.g. Global Accelerator listeners, NACL rules, Helm ingress with `port`), NEVER for `host`/`path`-only ingress.
        - 'world_cidr' ("open-world CIDR in `<key>`"): non-egress arg containing literal `0.0.0.0/0` or `::/0`.
        """
        src = mod_attrs.get("source", "").strip().strip('"').lower()
        name_low = mod_name.lower()
        if re.search(r"(?:security[-_]?group|(?:^|[/._-])sg(?:$|[/._-]))", src) or re.search(
            r"(?:security[-_]?group|(?:^|[_-])sg(?:$|[_-]))", name_low
        ):
            return "sg", mod_name
        if _extract_nested_hcl_blocks(mod_body, "ingress"):
            return "sg", "ingress"

        port_cidr_key = ""
        world_cidr_key = ""
        for k, v in mod_attrs.items():
            kl = k.lower()
            vl = v.strip().lower()
            if kl in _TF_MODULE_META_ARGS:
                continue
            if kl == "create_security_group":
                if vl == "true":
                    return "sg", k
                continue
            # Ignore pure SG-ID passthrough arguments ONLY when value has no CIDR literal and no port/cidr keys (R11-2)
            if kl in ("security_group_id", "security_group_ids", "vpc_security_group_ids", "additional_security_group_ids", "security_groups"):
                if not _has_hcl_cidr_literal(v) and not _hcl_sg_port_cidr_key_re.search(v):
                    continue
            if re.fullmatch(r"\[\s*aws_security_group\.[A-Za-z0-9_-]+\.id(?:\s*,\s*aws_security_group\.[A-Za-z0-9_-]+\.id)*\s*\]", vl) or re.fullmatch(r"aws_security_group\.[A-Za-z0-9_-]+\.id", vl):
                continue
            # SG-specific keys -> 'sg'
            if kl.startswith("ingress_with_"):
                return "sg", k
            if ("security_group" in kl or "security-group" in kl or re.search(r"(?:^|[_-])sg(?:[_-]|$)", kl)) and (
                "rule" in kl or _hcl_sg_rule_key_re.search(v) or _has_hcl_cidr_literal(v) or _hcl_sg_port_cidr_key_re.search(v)
            ):
                return "sg", k
            if "ingress" in kl and vl.startswith(("[", "{")):
                if "cidr" in kl or _hcl_sg_rule_key_re.search(v) or _has_hcl_cidr_literal(v):
                    return "sg", k
                if not port_cidr_key and _hcl_sg_port_cidr_key_re.search(v):
                    port_cidr_key = k
                elif not port_cidr_key and "rule" in kl and not _is_host_path_only_ingress_rules(v):
                    port_cidr_key = k
                continue
            # Non-SG modules with port/CIDR rule structures -> 'port_cidr'
            if not port_cidr_key:
                if kl in ("cidr_blocks", "from_port") or re.search(
                    r'(?:"|\b)(?:from_port|to_port|cidr_blocks|ipv6_cidr_blocks)(?:"|\b)[ \t]*[:=]', v
                ):
                    port_cidr_key = k
            # Non-egress open-world CIDR literal -> 'world_cidr'
            if not world_cidr_key and not any(tok in kl for tok in ("egress", "route", "destination", "outbound")):
                if _hcl_world_cidr_re.search(v):
                    world_cidr_key = k

        if port_cidr_key:
            return "port_cidr", port_cidr_key
        if world_cidr_key:
            return "world_cidr", world_cidr_key
        return "none", ""

    has_external_sg_rules = False
    emitted_sg_module = False
    for kind, res_type, res_name, start, end, body in blocks:
        if res_type in ("aws_security_group_rule", "aws_vpc_security_group_ingress_rule"):
            has_external_sg_rules = True
        elif kind == "module":
            m_attrs = _extract_top_level_hcl_attrs(body)
            mod_net_kind, mod_net_key = _classify_tf_module_network(res_name, body, m_attrs)
            if mod_net_kind == "sg":
                has_external_sg_rules = True
                emitted_sg_module = True
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="NET",
                    control_tags=["sg_module_present"],
                    summary=(
                        f"Terraform module `{res_name}` creates or configures security groups; "
                        "module contents are not evaluated."
                    ),
                    signal="warning",
                    file_path=rel_path,
                    line_start=start,
                    line_end=end,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"resource": f"module.{res_name}"},
                    context=0,
                )
            elif mod_net_kind == "port_cidr":
                has_external_sg_rules = True
                emitted_sg_module = True
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="NET",
                    control_tags=["module_port_cidr_args"],
                    summary=(
                        f"A Terraform module is called with port/CIDR rule arguments in `{mod_net_key}`; "
                        "module contents are not evaluated."
                    ),
                    signal="warning",
                    file_path=rel_path,
                    line_start=start,
                    line_end=end,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"resource": f"module.{res_name}", "argument": mod_net_key},
                    context=0,
                )
            elif mod_net_kind == "world_cidr":
                has_external_sg_rules = True
                emitted_sg_module = True
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="NET",
                    control_tags=["module_open_world_cidr"],
                    summary=(
                        f"A Terraform module is called with an open-world CIDR (`0.0.0.0/0` or `::/0`) "
                        f"in argument `{mod_net_key}`; module contents are not evaluated."
                    ),
                    signal="warning",
                    file_path=rel_path,
                    line_start=start,
                    line_end=end,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"resource": f"module.{res_name}", "argument": mod_net_key},
                    context=0,
                )

    # R5-54: Also detect any reference `module.<name>.*security_group*` or `module.<name>.*sg_id*` anywhere in the file
    sg_mod_ref_m = re.search(
        r"\b(module\.[A-Za-z_][A-Za-z0-9_-]*\.[A-Za-z0-9_]*(?:security_group|sg_id)[A-Za-z0-9_]*)\b",
        clean_text,
        re.IGNORECASE,
    )
    if sg_mod_ref_m:
        has_external_sg_rules = True
        if not emitted_sg_module:
            ref_ln = clean_text[: sg_mod_ref_m.start()].count("\n") + 1
            collector.add(
                domain="iac_encryption_infra",
                prefix="NET",
                control_tags=["sg_module_present"],
                summary=(
                    f"Reference `{sg_mod_ref_m.group(1)}` indicates a Terraform module creates or configures "
                    "security groups; module contents are not evaluated."
                ),
                signal="warning",
                file_path=rel_path,
                line_start=ref_ln,
                line_end=ref_ln,
                file_sha256=file_sha256,
                lines=lines,
                metadata={"reference": sg_mod_ref_m.group(1)},
                context=0,
            )

    if tf_repo_state is not None and has_external_sg_rules:
        tf_repo_state["has_external_sg_rules"] = True

    for kind, res_type, res_name, start, end, body in blocks:
        if kind in ("variable", "data"):
            continue

        top_attrs = _extract_top_level_hcl_attrs(body)

        # S-5 & R5-33: Ignore positive controls on resources with literal `count = 0` or `"0"`, flag non-literal count
        count_raw = top_attrs.get("count")
        is_count_zero = count_raw is not None and count_raw.strip().strip('"') == "0"
        is_cond_count = count_raw is not None and not re.fullmatch(r'"?\d+"?', count_raw.strip())
        cond_meta: dict[str, Any] = {"conditional_count": True} if is_cond_count else {}

        # Module blocks: detect explicit encrypted = false / storage_encrypted = false and transit encryption settings (S-5, R5-5, R10-9)
        if kind == "module":
            for enc_key in ("encrypted", "storage_encrypted", "at_rest_encryption_enabled", "infrastructure_encryption_enabled"):
                ev = top_attrs.get(enc_key)
                if ev is not None and ev.strip().strip('"').lower() == "false":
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
                        metadata={"resource": f"module.{res_name}", "attribute": enc_key, **cond_meta},
                        context=0,
                    )
            if not is_count_zero:
                for tls_attr in (
                    "transit_encryption_enabled",
                    "ssl_enforcement_enabled",
                    "enable_https_traffic_only",
                    "https_only",
                    "require_ssl",
                ):
                    t_state = _eval_tf_bool_attr(top_attrs.get(tls_attr), var_defaults)
                    if t_state == "false":
                        collector.add(
                            domain="iac_encryption_infra",
                            prefix="TLS",
                            control_tags=["transit_encryption_disabled"],
                            summary=f"Terraform module `{res_name}` disables transport encryption (`{tls_attr} = false`).",
                            signal="risk",
                            file_path=rel_path,
                            line_start=start,
                            line_end=end,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"resource": f"module.{res_name}", "attribute": tls_attr},
                            context=0,
                        )
                    elif t_state == "unresolved":
                        collector.add(
                            domain="iac_encryption_infra",
                            prefix="TLS",
                            control_tags=["transit_encryption_unresolved"],
                            summary=f"Terraform module `{res_name}` uses a non-literal `{tls_attr}` value (`{top_attrs.get(tls_attr)}`).",
                            signal="warning",
                            file_path=rel_path,
                            line_start=start,
                            line_end=end,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"resource": f"module.{res_name}", "attribute": tls_attr, "unresolved": True},
                            context=0,
                        )
            continue

        # R5-5: Global explicit encryption-at-rest and TLS/HTTPS disablement checks across ALL Terraform resource types
        if not is_count_zero:
            explicit_unenc_found = False
            if res_type not in ("aws_db_instance", "aws_rds_cluster"):
                for enc_attr in (
                    "at_rest_encryption_enabled",
                    "storage_encrypted",
                    "encrypted",
                    "sqs_managed_sse_enabled",
                    "infrastructure_encryption_enabled",
                ):
                    av = top_attrs.get(enc_attr)
                    if av is not None and av.strip().lower() == "false":
                        explicit_unenc_found = True
                        collector.add(
                            domain="iac_encryption_infra",
                            prefix="IAC",
                            control_tags=["storage_unencrypted_at_rest"],
                            summary=f"Terraform resource `{res_type}.{res_name}` explicitly disables encryption at rest (`{enc_attr} = false`).",
                            signal="risk",
                            file_path=rel_path,
                            line_start=start,
                            line_end=end,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"resource": f"{res_type}.{res_name}", "resource_type": res_type, "attribute": enc_attr, **cond_meta},
                            context=0,
                        )
                enc_type_val = top_attrs.get("encryption_type", "").strip().strip('"').upper()
                if enc_type_val == "NONE":
                    explicit_unenc_found = True
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="IAC",
                        control_tags=["storage_unencrypted_at_rest"],
                        summary=f"Terraform resource `{res_type}.{res_name}` disables encryption at rest (`encryption_type = \"NONE\"`).",
                        signal="risk",
                        file_path=rel_path,
                        line_start=start,
                        line_end=end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"resource": f"{res_type}.{res_name}", "resource_type": res_type, "attribute": "encryption_type", **cond_meta},
                        context=0,
                    )
                for nested_blk_name in ("encrypt_at_rest", "server_side_encryption"):
                    for nb in _extract_nested_hcl_blocks(body, nested_blk_name):
                        nb_attrs = _extract_top_level_hcl_attrs("{" + nb + "}")
                        if nb_attrs.get("enabled", "").strip().strip('"').lower() == "false":
                            explicit_unenc_found = True
                            collector.add(
                                domain="iac_encryption_infra",
                                prefix="IAC",
                                control_tags=["storage_unencrypted_at_rest"],
                                summary=f"Terraform resource `{res_type}.{res_name}` explicitly disables `{nested_blk_name}` (`enabled = false`).",
                                signal="risk",
                                file_path=rel_path,
                                line_start=start,
                                line_end=end,
                                file_sha256=file_sha256,
                                lines=lines,
                                metadata={"resource": f"{res_type}.{res_name}", "resource_type": res_type, "attribute": f"{nested_blk_name}.enabled", **cond_meta},
                                context=0,
                            )
                # R10-14: Detect `aws_launch_template` `block_device_mappings { ebs { encrypted = false } }`
                if res_type == "aws_launch_template":
                    for bdm_blk in _extract_nested_hcl_blocks(body, "block_device_mappings"):
                        for ebs_blk in _extract_nested_hcl_blocks(bdm_blk, "ebs"):
                            ebs_attrs = _extract_top_level_hcl_attrs("{" + ebs_blk + "}")
                            if ebs_attrs.get("encrypted", "").strip().strip('"').lower() == "false":
                                explicit_unenc_found = True
                                collector.add(
                                    domain="iac_encryption_infra",
                                    prefix="IAC",
                                    control_tags=["storage_unencrypted_at_rest"],
                                    summary=(
                                        f"Terraform resource `{res_type}.{res_name}` explicitly disables EBS encryption "
                                        "(`block_device_mappings.ebs.encrypted = false`)."
                                    ),
                                    signal="risk",
                                    file_path=rel_path,
                                    line_start=start,
                                    line_end=end,
                                    file_sha256=file_sha256,
                                    lines=lines,
                                    metadata={
                                        "resource": f"{res_type}.{res_name}",
                                        "resource_type": res_type,
                                        "attribute": "block_device_mappings.ebs.encrypted",
                                        **cond_meta,
                                    },
                                    context=0,
                                )

            # R5-5 & R10-9: Global explicit TLS/HTTPS disablement (bare, quoted, and variable-resolved) across ALL Terraform resource types
            for tls_attr in (
                "transit_encryption_enabled",
                "ssl_enforcement_enabled",
                "enable_https_traffic_only",
                "https_only",
                "require_ssl",
            ):
                t_state = _eval_tf_bool_attr(top_attrs.get(tls_attr), var_defaults)
                if t_state == "false":
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="TLS",
                        control_tags=["transit_encryption_disabled"],
                        summary=f"Terraform resource `{res_type}.{res_name}` disables transport encryption (`{tls_attr} = false`).",
                        signal="risk",
                        file_path=rel_path,
                        line_start=start,
                        line_end=end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"resource": f"{res_type}.{res_name}", "attribute": tls_attr},
                        context=0,
                    )
                elif t_state == "unresolved":
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="TLS",
                        control_tags=["transit_encryption_unresolved"],
                        summary=f"Terraform resource `{res_type}.{res_name}` uses a non-literal `{tls_attr}` value (`{top_attrs.get(tls_attr)}`).",
                        signal="warning",
                        file_path=rel_path,
                        line_start=start,
                        line_end=end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"resource": f"{res_type}.{res_name}", "attribute": tls_attr, "unresolved": True},
                        context=0,
                    )
            # R11-4: `_extract_nested_hcl_blocks(body, "ip_configuration")` already finds blocks nested inside `settings { ... }`
            for ip_cfg_blk in _extract_nested_hcl_blocks(body, "ip_configuration"):
                ip_attrs = _extract_top_level_hcl_attrs("{" + ip_cfg_blk + "}")
                ip_ssl_state = _eval_tf_bool_attr(ip_attrs.get("require_ssl"), var_defaults)
                if ip_ssl_state == "false":
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="TLS",
                        control_tags=["transit_encryption_disabled"],
                        summary=f"Terraform resource `{res_type}.{res_name}` sets `ip_configuration.require_ssl = false`.",
                        signal="risk",
                        file_path=rel_path,
                        line_start=start,
                        line_end=end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"resource": f"{res_type}.{res_name}", "attribute": "ip_configuration.require_ssl"},
                        context=0,
                    )
                elif ip_ssl_state == "unresolved":
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="TLS",
                        control_tags=["transit_encryption_unresolved"],
                        summary=f"Terraform resource `{res_type}.{res_name}` uses a non-literal `ip_configuration.require_ssl` value.",
                        signal="warning",
                        file_path=rel_path,
                        line_start=start,
                        line_end=end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"resource": f"{res_type}.{res_name}", "attribute": "ip_configuration.require_ssl", "unresolved": True},
                        context=0,
                    )
            for mt_attr in ("min_tls_version", "minimum_tls_version"):
                mt_val = top_attrs.get(mt_attr, "").strip().strip('"').upper()
                if mt_val in ("TLS1_0", "TLS1_1", "1.0", "1.1", "TLSV1", "TLSV1.0", "TLSV1.1", "TLSV1_0", "TLSV1_1"):
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="TLS",
                        control_tags=["tls_policy_legacy"],
                        summary=f"Terraform resource `{res_type}.{res_name}` allows legacy TLS (`{mt_attr} = \"{mt_val}\"`).",
                        signal="risk",
                        file_path=rel_path,
                        line_start=start,
                        line_end=end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"resource": f"{res_type}.{res_name}", "tls_policy": mt_val},
                        context=0,
                    )
            for param_blk in _extract_nested_hcl_blocks(body, "parameter"):
                p_attrs = _extract_top_level_hcl_attrs("{" + param_blk + "}")
                p_name = p_attrs.get("name", "").strip().strip('"').lower()
                p_val = p_attrs.get("value", "").strip().strip('"').lower()
                if p_name in ("rds.force_ssl", "require_secure_transport") and p_val in ("0", "off", "false"):
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="TLS",
                        control_tags=["transit_encryption_disabled"],
                        summary=f"Terraform parameter group `{res_type}.{res_name}` disables SSL enforcement (`{p_name} = \"{p_val}\"`).",
                        signal="risk",
                        file_path=rel_path,
                        line_start=start,
                        line_end=end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"resource": f"{res_type}.{res_name}", "parameter": p_name, "value": p_val},
                        context=0,
                    )
            if re.search(r"""(?i)\bsslmode[ \t]*=[ \t]*['"]?disable['"]?\b""", body):
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="TLS",
                    control_tags=["transit_encryption_disabled"],
                    summary=f"Terraform resource `{res_type}.{res_name}` contains `sslmode=disable`.",
                    signal="risk",
                    file_path=rel_path,
                    line_start=start,
                    line_end=end,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"resource": f"{res_type}.{res_name}", "sslmode": "disable"},
                    context=0,
                )

            # R5-5: Unevaluated datastore types halt AP-11 (D15/D17)
            _uneval_ds_types = frozenset(
                {
                    "aws_opensearch_domain",
                    "aws_elasticsearch_domain",
                    "aws_dynamodb_table",
                    "aws_sqs_queue",
                    "aws_sns_topic",
                    "aws_kinesis_stream",
                    "aws_docdb_cluster",
                    "aws_neptune_cluster",
                    "aws_msk_cluster",
                    "google_storage_bucket",
                    "google_sql_database_instance",
                    "google_bigquery_dataset",
                    "google_compute_disk",
                    "azurerm_storage_account",
                    "azurerm_managed_disk",
                    "azurerm_cosmosdb_account",
                }
            )
            is_uneval_ds = (
                res_type in _uneval_ds_types
                or res_type.startswith(("aws_elasticache_", "azurerm_mssql_", "azurerm_postgresql_"))
            )
            if is_uneval_ds and not explicit_unenc_found:
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="IAC",
                    control_tags=["datastore_type_unevaluated"],
                    summary=f"Data-store resource `{res_type}.{res_name}` is not evaluated by AP-11 encryption-at-rest rules.",
                    signal="warning",
                    file_path=rel_path,
                    line_start=start,
                    line_end=end,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"resource": f"{res_type}.{res_name}", "resource_type": res_type},
                    context=0,
                )

        # Track S3 buckets repo-wide scoped by directory (R5-29, R5-30, R5-33, R7-16 inline SSE/versioning, R10-12 cardinality)
        if res_type == "aws_s3_bucket" and not is_count_zero:
            if tf_repo_state is not None:
                lit_bname = top_attrs.get("bucket", "").strip('"')
                tf_repo_state["s3_buckets"].append((dir_key, res_name, lit_bname, rel_path, start, end, file_sha256, lines))
                has_fe = "for_each" in top_attrs
                c_str = (count_raw or "").strip()
                allow_idx0 = (
                    not has_fe
                    and bool(c_str)
                    and (
                        c_str.strip('"') == "1"
                        or bool(re.search(r"\?\s*1\s*:\s*0\s*$", c_str))
                        or bool(re.search(r"\?\s*0\s*:\s*1\s*$", c_str))
                    )
                )
                tf_repo_state.setdefault("s3_bucket_allow_idx0", {})[(dir_key, res_name)] = allow_idx0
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
            b_inline_ref = f"aws_s3_bucket.{res_name}.id"
            # R7-16: Legacy inline `server_side_encryption_configuration { ... }` (AWS provider v3 syntax)
            inline_sse = _extract_nested_hcl_blocks(body, "server_side_encryption_configuration")
            if inline_sse:
                if tf_repo_state is not None:
                    tf_repo_state["sse_any_covered_s3"].add((dir_key, b_inline_ref))
                inline_def_blocks = _extract_nested_hcl_blocks(inline_sse[0], "apply_server_side_encryption_by_default")
                for db_block in (inline_def_blocks or [inline_sse[0]]):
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
                            summary=f"S3 bucket `{res_name}` inline SSE uses non-literal `sse_algorithm = {raw_algo}`.",
                            signal="warning",
                            file_path=rel_path,
                            line_start=start,
                            line_end=end,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"resource": f"{res_type}.{res_name}", "unresolved": True, **cond_meta},
                            context=0,
                        )
                    elif algo.lower() in ("aws:kms", "aws:kms:dsse") or (has_kms_ref and algo.lower() != "aes256"):
                        if tf_repo_state is not None:
                            tf_repo_state["sse_kms_covered_s3"].add((dir_key, b_inline_ref))
                        collector.add(
                            domain="iac_encryption_infra",
                            prefix="IAC",
                            control_tags=["encryption_at_rest", "s3_encryption", "s3_encryption_kms"],
                            summary=f"S3 bucket `{res_name}` inline server-side encryption specifies KMS (`{algo or 'kms_master_key_id'}`).",
                            signal="positive",
                            file_path=rel_path,
                            line_start=start,
                            line_end=end,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"resource": f"{res_type}.{res_name}", "algorithm": algo or "aws:kms", "kms": True, **cond_meta},
                            context=0,
                        )
                    else:
                        collector.add(
                            domain="iac_encryption_infra",
                            prefix="IAC",
                            control_tags=["s3_encryption_aes256_no_kms"],
                            summary=f"S3 bucket `{res_name}` inline encryption uses `{algo or 'AES256'}` (SSE-S3) rather than KMS-managed keys.",
                            signal="warning",
                            file_path=rel_path,
                            line_start=start,
                            line_end=end,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"resource": f"{res_type}.{res_name}", "algorithm": algo or "AES256", "kms": False},
                            context=0,
                        )
            # R7-16: Legacy inline `versioning { enabled = true/false }` (AWS provider v3 syntax)
            inline_ver = _extract_nested_hcl_blocks(body, "versioning")
            if inline_ver:
                if tf_repo_state is not None:
                    tf_repo_state["versioning_any_s3"].add((dir_key, b_inline_ref))
                v_attrs = _extract_top_level_hcl_attrs("{" + inline_ver[0] + "}")
                en_raw = v_attrs.get("enabled", "")
                if en_raw == "true":
                    if tf_repo_state is not None:
                        tf_repo_state["versioning_enabled_s3"].add((dir_key, b_inline_ref))
                    collector.add(
                        domain="logging_monitoring",
                        prefix="BKP",
                        control_tags=["backup_configured", "versioning_enabled"],
                        summary=f"S3 object versioning enabled inline on `{res_name}` for point-in-time recovery.",
                        signal="positive",
                        file_path=rel_path,
                        line_start=start,
                        line_end=end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"resource": f"{res_type}.{res_name}", "status": "Enabled", **cond_meta},
                        context=0,
                    )
                elif en_raw == "false":
                    collector.add(
                        domain="logging_monitoring",
                        prefix="BKP",
                        control_tags=["versioning_disabled"],
                        summary=f"S3 bucket `{res_name}` disables inline object versioning (`enabled = false`).",
                        signal="warning",
                        file_path=rel_path,
                        line_start=start,
                        line_end=end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"resource": f"{res_type}.{res_name}", "status": "Disabled"},
                        context=0,
                    )
                elif en_raw:
                    collector.add(
                        domain="logging_monitoring",
                        prefix="BKP",
                        control_tags=["backup_unresolved"],
                        summary=f"S3 bucket `{res_name}` inline versioning uses non-literal `enabled = {en_raw}`.",
                        signal="warning",
                        file_path=rel_path,
                        line_start=start,
                        line_end=end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"resource": f"{res_type}.{res_name}", "unresolved": True},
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

        # KMS Key & Rotation (A-3, R5-32, R5-40)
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
            elif res_type == "azurerm_key_vault_key":
                rot_enabled = False
                rot_detail = (
                    "Azure Key Vault key rotation (`rotation_policy`) is not statically evaluated by Aegis-Prep."
                )
            else:
                ekr = top_attrs.get("enable_key_rotation", "")
                if ekr == "true":
                    rpd_raw = top_attrs.get("rotation_period_in_days")
                    if rpd_raw is None:
                        rot_enabled = True
                        rot_detail = "`enable_key_rotation = true` detected."
                    else:
                        rpd_m = re.fullmatch(r'"?(\d+)"?', rpd_raw)
                        if rpd_m:
                            rpd_days = int(rpd_m.group(1))
                            if 1 <= rpd_days <= 366:
                                rot_enabled = True
                                rot_detail = f"`enable_key_rotation = true` with `rotation_period_in_days = {rpd_days}` (<= 366 days) detected."
                            else:
                                rot_enabled = False
                                rot_detail = f"`rotation_period_in_days = {rpd_days}` exceeds annual rotation threshold (366 days)."
                        else:
                            rot_enabled = False
                            rot_detail = f"Non-literal `rotation_period_in_days = {rpd_raw}` cannot be verified as <= 366 days."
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
                metadata={"resource": f"{res_type}.{res_name}", "key_rotation": rot_enabled, **cond_meta},
                context=0,
            )

        # S3 Encryption at Rest (S-5, R5-30, R9-4: directory-scoped per-bucket tracking + for_each/unmatched)
        elif res_type == "aws_s3_bucket_server_side_encryption_configuration":
            if is_count_zero:
                continue
            bucket_ref_norm = _resolve_tf_s3_bucket_ref(top_attrs)
            if tf_repo_state is not None and bucket_ref_norm:
                tf_repo_state["sse_any_covered_s3"].add((dir_key, bucket_ref_norm))
                tf_repo_state.setdefault("sse_configs", []).append(
                    (dir_key, bucket_ref_norm, res_type, res_name, rel_path, start, end, file_sha256, lines)
                )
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
                        metadata={"resource": f"{res_type}.{res_name}", "unresolved": True, **cond_meta},
                        context=0,
                    )
                elif algo.lower() in ("aws:kms", "aws:kms:dsse") or (has_kms_ref and algo.lower() != "aes256"):
                    if tf_repo_state is not None and bucket_ref_norm:
                        tf_repo_state["sse_kms_covered_s3"].add((dir_key, bucket_ref_norm))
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
                        metadata={"resource": f"{res_type}.{res_name}", "algorithm": algo or "aws:kms", "kms": True, **cond_meta},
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
                        metadata={"resource": f"{res_type}.{res_name}", "algorithm": algo or "AES256", "kms": False, **cond_meta},
                        context=0,
                    )

        # Other AWS Storage resources (S-5 & R5-30: omitted encrypted halts AP-11)
        elif res_type in ("aws_ebs_volume", "aws_efs_file_system", "aws_redshift_cluster"):
            if is_count_zero:
                continue
            enc_val = top_attrs.get("encrypted")
            if enc_val is None:
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="IAC",
                    control_tags=["storage_unencrypted_at_rest"],
                    summary=(
                        f"Storage resource `{res_type}.{res_name}` omits `encrypted = true` "
                        "(relies on provider default or account-level setting)."
                    ),
                    signal="warning",
                    file_path=rel_path,
                    line_start=start,
                    line_end=end,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"resource": f"{res_type}.{res_name}", "resource_type": res_type},
                    context=0,
                )
            elif enc_val == "false":
                # Already emitted by global explicit check above; skip duplicate
                pass
            elif enc_val != "true":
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

        # AWS Managed DB Encryption & Backups (S-5, R5-33, R5-38, R10-10)
        elif res_type in ("aws_db_instance", "aws_rds_cluster"):
            if is_count_zero:
                continue
            # R5-38 & R10-10: Concrete read replicas inherit omitted encryption/backup settings,
            # but explicit `storage_encrypted = false` / `backup_retention_period = 0` are ALWAYS evaluated,
            # and `null` / `""` / `var.*` / `local.*` are evaluated as normal DB instances.
            rep_raw = top_attrs.get("replicate_source_db", "").strip()
            is_concrete_replica = bool(
                rep_raw
                and rep_raw.lower() != "null"
                and rep_raw not in ('""', "''")
                and not rep_raw.startswith(("var.", "local."))
            )
            se_val = top_attrs.get("storage_encrypted")
            se_low = se_val.strip().strip('"').lower() if se_val is not None else None
            if is_concrete_replica:
                if se_low == "false":
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="IAC",
                        control_tags=["db_unencrypted_at_rest"],
                        summary=f"Managed database replica `{res_type}.{res_name}` explicitly sets `storage_encrypted = false`.",
                        signal="risk",
                        file_path=rel_path,
                        line_start=start,
                        line_end=end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"resource": f"{res_type}.{res_name}"},
                        context=0,
                    )
                bak_rep = top_attrs.get("backup_retention_period")
                if bak_rep is not None and re.fullmatch(r'"?0+"?', bak_rep.strip()):
                    collector.add(
                        domain="logging_monitoring",
                        prefix="BKP",
                        control_tags=["backup_disabled"],
                        summary=f"Managed database replica `{res_type}.{res_name}` explicitly disables automated backups (`backup_retention_period = 0`).",
                        signal="warning",
                        file_path=rel_path,
                        line_start=start,
                        line_end=end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"resource": f"{res_type}.{res_name}", "backup_retention_days": 0},
                        context=0,
                    )
                continue
            if se_val == "true":
                kms_attr_present = any(k in top_attrs for k in ("kms_key_id", "kms_key_name", "encryption_key"))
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
                        metadata={"resource": f"{res_type}.{res_name}", "kms": True, **cond_meta},
                        context=0,
                    )
                elif not kms_attr_present:
                    # R5-38: Omitted kms_key_id with storage_encrypted = true uses AWS-managed aws/rds KMS key
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="IAC",
                        control_tags=["encryption_at_rest", "db_encryption", "db_encryption_kms"],
                        summary=f"Managed database `{res_type}.{res_name}` sets `storage_encrypted = true` (uses AWS-managed KMS key).",
                        signal="positive",
                        file_path=rel_path,
                        line_start=start,
                        line_end=end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"resource": f"{res_type}.{res_name}", "kms": "aws_managed", **cond_meta},
                        context=0,
                    )
                else:
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="IAC",
                        control_tags=["encryption_at_rest", "db_encryption", "db_encryption_no_kms"],
                        summary=(
                            f"Managed database `{res_type}.{res_name}` sets `storage_encrypted = true` "
                            "with an empty or null KMS key reference."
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
            if bak_raw is None:
                if res_type == "aws_rds_cluster":
                    # R6-30: Aurora clusters default to 1-day retention and cannot be disabled; halt neutrally
                    collector.add(
                        domain="logging_monitoring",
                        prefix="BKP",
                        control_tags=["backup_retention_default"],
                        summary=(
                            f"Managed database cluster `{res_type}.{res_name}` omits `backup_retention_period`; "
                            "provider default (1 day) applies."
                        ),
                        signal="warning",
                        file_path=rel_path,
                        line_start=start,
                        line_end=end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"resource": f"{res_type}.{res_name}", "backup_retention_days": 1, "provider_default": True},
                        context=0,
                    )
                else:
                    # R5-33: Omitting backup_retention_period on aws_db_instance defaults to 0 (no automated backups)
                    collector.add(
                        domain="logging_monitoring",
                        prefix="BKP",
                        control_tags=["backup_disabled"],
                        summary=f"Managed database `{res_type}.{res_name}` omits `backup_retention_period` (provider default is 0 / disabled).",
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
                            metadata={"resource": f"{res_type}.{res_name}", "backup_retention_days": days, **cond_meta},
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

        # S3 Public Access Block (bucket-level & account-level, directory-scoped) (S-5 & R5-29)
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
            if tf_repo_state is not None:
                if res_type == "aws_s3_account_public_access_block":
                    if blocks_all:
                        tf_repo_state["account_pab_dirs"].add(dir_key)
                else:
                    bref = _resolve_tf_s3_bucket_ref(top_attrs)
                    if bref:
                        tf_repo_state.setdefault("pab_configs", []).append(
                            (dir_key, bref, res_type, res_name, rel_path, start, end, file_sha256, lines)
                        )
                        if blocks_all:
                            tf_repo_state["pab_covered_s3"].add((dir_key, bref))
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
                metadata={"resource": f"{res_type}.{res_name}", "blocks_all": blocks_all, **cond_meta},
                context=0,
            )

        # S3 Versioning (S-5, R5-33, R9-4: directory-scoped per-bucket tracking + for_each/unmatched)
        elif res_type == "aws_s3_bucket_versioning":
            if is_count_zero:
                continue
            bref_ver = _resolve_tf_s3_bucket_ref(top_attrs)
            if tf_repo_state is not None and bref_ver:
                tf_repo_state["versioning_any_s3"].add((dir_key, bref_ver))
                tf_repo_state.setdefault("ver_configs", []).append(
                    (dir_key, bref_ver, res_type, res_name, rel_path, start, end, file_sha256, lines)
                )
            vc_blocks = _extract_nested_hcl_blocks(body, "versioning_configuration")
            vc_attrs = _extract_top_level_hcl_attrs("{" + vc_blocks[0] + "}") if vc_blocks else top_attrs
            raw_status = vc_attrs.get("status", "")
            st_m = re.fullmatch(r'"([^"$]+)"', raw_status)
            if st_m:
                st_val = st_m.group(1)
                if st_val == "Enabled":
                    if tf_repo_state is not None and bref_ver:
                        tf_repo_state["versioning_enabled_s3"].add((dir_key, bref_ver))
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
                        metadata={"resource": f"{res_type}.{res_name}", "status": "Enabled", **cond_meta},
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

        # TLS Enforcement on Load Balancers / CloudFront / S3 Bucket Policy (S-2, A-3, R5-31, R5-34, R7-15, R7-17)
        elif res_type in ("aws_lb_listener", "aws_alb_listener", "aws_cloudfront_distribution", "aws_s3_bucket_policy"):
            if is_count_zero:
                continue
            if res_type in ("aws_lb_listener", "aws_alb_listener"):
                proto_raw_opt = top_attrs.get("protocol")
                ssl_raw = top_attrs.get("ssl_policy")
                lb_arn_raw = top_attrs.get("load_balancer_arn", "").strip()
                lb_ref_name: str | None = None
                lb_ref_m = re.fullmatch(r"aws_(?:lb|alb)\.([A-Za-z_][A-Za-z0-9_-]*)(?:\[[^\]]+\])?\.(?:arn|id)", lb_arn_raw)
                if lb_ref_m:
                    lb_ref_name = lb_ref_m.group(1)
                elif re.fullmatch(r"each\.value\.(?:arn|id)", lb_arn_raw):
                    fe_lb_m = re.fullmatch(r"aws_(?:lb|alb)\.([A-Za-z_][A-Za-z0-9_-]*)", top_attrs.get("for_each", "").strip())
                    if fe_lb_m:
                        lb_ref_name = fe_lb_m.group(1)
                lb_types_map = tf_repo_state.get("lb_types", {}) if tf_repo_state is not None else {}
                gwlb_set = tf_repo_state.get("gwlb_names", set()) if tf_repo_state is not None else set()
                lb_type = lb_types_map.get((dir_key, lb_ref_name)) if lb_ref_name else None
                if lb_type is None and lb_ref_name and (dir_key, lb_ref_name) in gwlb_set:
                    lb_type = "gateway"
                # R7-15 & R9-9: Gateway Load Balancer listeners operate at Layer 3 (GENEVE, no protocol/port/TLS)
                if lb_type == "gateway" and proto_raw_opt is None and ssl_raw is None:
                    continue
                def_actions, had_unres_da_dyn = _extract_static_and_dynamic_hcl_blocks(body, "default_action")
                da_states: list[str] = []
                for da in def_actions:
                    da_attrs = _extract_top_level_hcl_attrs("{" + da + "}")
                    da_type = da_attrs.get("type", "").strip().strip('"').lower()
                    if da_type != "redirect":
                        da_states.append("not_redirect")
                        continue
                    redir_blocks, had_unres_r_dyn = _extract_static_and_dynamic_hcl_blocks(da, "redirect")
                    if had_unres_r_dyn:
                        da_states.append("unresolved_redirect")
                        continue
                    if not redir_blocks:
                        da_states.append("plaintext_redirect")
                        continue
                    r_states: list[str] = []
                    for rb in redir_blocks:
                        rb_attrs = _extract_top_level_hcl_attrs("{" + rb + "}")
                        r_proto = rb_attrs.get("protocol")
                        if r_proto is None:
                            r_states.append("plaintext_redirect")
                        else:
                            rp_s = r_proto.strip()
                            rp_m = re.fullmatch(r'"([^"$]+)"', rp_s)
                            if rp_m:
                                val_up = rp_m.group(1).strip().upper()
                                if val_up == "HTTPS":
                                    r_states.append("https_redirect")
                                else:
                                    # Includes "HTTP" and "#{protocol}" placeholder
                                    r_states.append("plaintext_redirect")
                            else:
                                r_states.append("unresolved_redirect")
                    if all(rs == "https_redirect" for rs in r_states):
                        da_states.append("https_redirect")
                    elif any(rs == "plaintext_redirect" for rs in r_states):
                        da_states.append("plaintext_redirect")
                    else:
                        da_states.append("unresolved_redirect")

                is_redirect = (
                    not had_unres_da_dyn
                    and bool(da_states)
                    and all(ds == "https_redirect" for ds in da_states)
                )
                redirect_proto_unresolved = (
                    had_unres_da_dyn
                    or (
                        bool(da_states)
                        and not is_redirect
                        and all(ds in ("https_redirect", "unresolved_redirect") for ds in da_states)
                    )
                )
                if redirect_proto_unresolved and ssl_raw is None:
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="TLS",
                        control_tags=["lb_listener_redirect_unresolved"],
                        summary=(
                            f"Load balancer listener `{res_type}.{res_name}` redirects traffic, but the redirect target "
                            "protocol could not be resolved statically."
                        ),
                        signal="warning",
                        file_path=rel_path,
                        line_start=start,
                        line_end=end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"resource": f"{res_type}.{res_name}", "unresolved": True},
                        context=0,
                    )
                elif not is_redirect:
                    if proto_raw_opt is None:
                        if ssl_raw is None:
                            if lb_type in ("application", "network") or res_type == "aws_alb_listener":
                                collector.add(
                                    domain="iac_encryption_infra",
                                    prefix="TLS",
                                    control_tags=["plaintext_listener"],
                                    summary=(
                                        f"Load balancer listener `{res_type}.{res_name}` omits `protocol` and `ssl_policy` "
                                        "without an HTTPS redirect (provider defaults to HTTP)."
                                    ),
                                    signal="risk",
                                    file_path=rel_path,
                                    line_start=start,
                                    line_end=end,
                                    file_sha256=file_sha256,
                                    lines=lines,
                                    metadata={"resource": f"{res_type}.{res_name}", "protocol": "omitted"},
                                    context=0,
                                )
                            else:
                                collector.add(
                                    domain="iac_encryption_infra",
                                    prefix="TLS",
                                    control_tags=["lb_listener_type_unresolved"],
                                    summary=(
                                        f"Load balancer listener `{res_type}.{res_name}` omits `protocol` and `ssl_policy`, "
                                        "and the target load balancer type could not be resolved statically."
                                    ),
                                    signal="warning",
                                    file_path=rel_path,
                                    line_start=start,
                                    line_end=end,
                                    file_sha256=file_sha256,
                                    lines=lines,
                                    metadata={"resource": f"{res_type}.{res_name}", "protocol": "omitted", "unresolved": True},
                                    context=0,
                                )
                    else:
                        pm = re.fullmatch(r'"([^"$]+)"', proto_raw_opt)
                        if pm:
                            if pm.group(1).upper() == "HTTP":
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
                        elif ssl_raw is None:
                            collector.add(
                                domain="iac_encryption_infra",
                                prefix="TLS",
                                control_tags=["lb_listener_protocol_unresolved"],
                                summary=(
                                    f"Load balancer listener `{res_type}.{res_name}` uses non-literal "
                                    f"`protocol = {proto_raw_opt}` without `ssl_policy` or HTTPS redirect."
                                ),
                                signal="warning",
                                file_path=rel_path,
                                line_start=start,
                                line_end=end,
                                file_sha256=file_sha256,
                                lines=lines,
                                metadata={"resource": f"{res_type}.{res_name}", "protocol": proto_raw_opt, "unresolved": True},
                                context=0,
                            )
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
                            metadata={"resource": f"{res_type}.{res_name}", "tls_policy": sm.group(1), **cond_meta},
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
                elif proto_raw_opt is not None:
                    # R6-29: HTTPS/TLS listener omitting ssl_policy falls back to provider default (ELBSecurityPolicy-2016-08)
                    pm_tls = re.fullmatch(r'"([^"$]+)"', proto_raw_opt)
                    if pm_tls and pm_tls.group(1).upper() in ("HTTPS", "TLS"):
                        collector.add(
                            domain="iac_encryption_infra",
                            prefix="TLS",
                            control_tags=["tls_policy_omitted"],
                            summary=(
                                f"Load balancer listener `{res_type}.{res_name}` uses `{pm_tls.group(1).upper()}` "
                                "with `ssl_policy` not set; provider default applies."
                            ),
                            signal="warning",
                            file_path=rel_path,
                            line_start=start,
                            line_end=end,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"resource": f"{res_type}.{res_name}", "protocol": pm_tls.group(1).upper()},
                            context=0,
                        )

            elif res_type == "aws_cloudfront_distribution":
                # R7-15, R7-17, R8-4, R9-6: Every static or dynamic cache behavior must set literal `redirect-to-https` or `https-only`
                cb_def, unres_def_cb = _extract_static_and_dynamic_hcl_blocks(body, "default_cache_behavior")
                cb_ord, unres_ord_cb = _extract_static_and_dynamic_hcl_blocks(body, "ordered_cache_behavior")
                cb_blocks = cb_def + cb_ord
                vpp_plain = False
                vpp_unres = unres_def_cb or unres_ord_cb
                if not cb_blocks:
                    vpp_unres = True
                for cb in cb_blocks:
                    cb_attrs = _extract_top_level_hcl_attrs("{" + cb + "}")
                    vpp_raw = cb_attrs.get("viewer_protocol_policy")
                    if vpp_raw is None:
                        vpp_unres = True
                    else:
                        vm = re.fullmatch(r'"([^"$]+)"', vpp_raw)
                        if vm:
                            vpp_low = vm.group(1).lower()
                            if vpp_low == "allow-all":
                                vpp_plain = True
                            elif vpp_low not in ("redirect-to-https", "https-only"):
                                vpp_unres = True
                        else:
                            vpp_unres = True
                if vpp_plain:
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="TLS",
                        control_tags=["cloudfront_plaintext_allowed"],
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
                if vpp_unres:
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="TLS",
                        control_tags=["cloudfront_vpp_unresolved"],
                        summary=(
                            f"CloudFront distribution `{res_name}` omits or uses a non-literal `viewer_protocol_policy` "
                            "(must be literal `redirect-to-https` or `https-only`)."
                        ),
                        signal="warning",
                        file_path=rel_path,
                        line_start=start,
                        line_end=end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"resource": f"{res_type}.{res_name}", "unresolved": True},
                        context=0,
                    )

                # R11-1: Evaluate EVERY `viewer_certificate` block (static & dynamic); pass only if all blocks pass
                vc_blocks, had_unres_vc_dyn = _extract_static_and_dynamic_hcl_blocks(body, "viewer_certificate")
                vc_good_policies: list[str] = []
                vc_had_failure = False
                if had_unres_vc_dyn:
                    vc_had_failure = True
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="TLS",
                        control_tags=["cloudfront_default_cert_unresolved"],
                        summary=(
                            f"CloudFront distribution `{res_name}` defines `viewer_certificate` dynamically "
                            "and could not be resolved statically."
                        ),
                        signal="warning",
                        file_path=rel_path,
                        line_start=start,
                        line_end=end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"resource": f"{res_type}.{res_name}", "unresolved": True},
                        context=0,
                    )
                if not vc_blocks and not had_unres_vc_dyn:
                    vc_had_failure = True
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="TLS",
                        control_tags=["tls_policy_omitted"],
                        summary=(
                            f"CloudFront distribution `{res_name}` omits `minimum_protocol_version`; "
                            "provider default TLS policy applies."
                        ),
                        signal="warning",
                        file_path=rel_path,
                        line_start=start,
                        line_end=end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"resource": f"{res_type}.{res_name}", "minimum_protocol_version": None},
                        context=0,
                    )
                for vc_blk in vc_blocks:
                    vc_attrs = _extract_top_level_hcl_attrs("{" + vc_blk + "}")
                    def_cert_raw = vc_attrs.get("cloudfront_default_certificate")
                    mp_raw = vc_attrs.get("minimum_protocol_version")
                    if def_cert_raw is not None and def_cert_raw.strip().lower() == "true":
                        vc_had_failure = True
                        collector.add(
                            domain="iac_encryption_infra",
                            prefix="TLS",
                            control_tags=["cloudfront_default_certificate_used"],
                            summary=(
                                f"CloudFront distribution `{res_name}` uses the default CloudFront certificate "
                                "(`cloudfront_default_certificate = true`); `minimum_protocol_version` is not applied."
                            ),
                            signal="warning",
                            file_path=rel_path,
                            line_start=start,
                            line_end=end,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"resource": f"{res_type}.{res_name}", "cloudfront_default_certificate": True},
                            context=0,
                        )
                    elif def_cert_raw is not None and def_cert_raw.strip().lower() != "false":
                        vc_had_failure = True
                        collector.add(
                            domain="iac_encryption_infra",
                            prefix="TLS",
                            control_tags=["cloudfront_default_cert_unresolved"],
                            summary=(
                                f"CloudFront distribution `{res_name}` uses non-literal "
                                f"`cloudfront_default_certificate = {def_cert_raw}`."
                            ),
                            signal="warning",
                            file_path=rel_path,
                            line_start=start,
                            line_end=end,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"resource": f"{res_type}.{res_name}", "unresolved": True},
                            context=0,
                        )
                    elif mp_raw is not None:
                        sm = re.fullmatch(r'"([^"$]+)"', mp_raw.strip())
                        if sm and _ALLOWED_MIN_PROTOCOL_RE.match(sm.group(1)):
                            vc_good_policies.append(sm.group(1))
                        else:
                            vc_had_failure = True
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
                    else:
                        vc_had_failure = True
                        collector.add(
                            domain="iac_encryption_infra",
                            prefix="TLS",
                            control_tags=["tls_policy_omitted"],
                            summary=(
                                f"CloudFront distribution `{res_name}` omits `minimum_protocol_version`; "
                                "provider default TLS policy applies."
                            ),
                            signal="warning",
                            file_path=rel_path,
                            line_start=start,
                            line_end=end,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"resource": f"{res_type}.{res_name}", "minimum_protocol_version": None},
                            context=0,
                        )
                if vc_blocks and not vc_had_failure and vc_good_policies and not vpp_plain and not vpp_unres:
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="TLS",
                        control_tags=["encryption_in_transit", "tls_enforced"],
                        summary=f"CloudFront TLS minimum protocol configured on `{res_name}` (`{vc_good_policies[0]}`).",
                        signal="positive",
                        file_path=rel_path,
                        line_start=start,
                        line_end=end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"resource": f"{res_type}.{res_name}", "tls_policy": vc_good_policies[0], **cond_meta},
                        context=0,
                    )

            elif res_type == "aws_s3_bucket_policy":
                policy_ref = top_attrs.get("policy", "").strip()
                doc_m = re.fullmatch(r"data\.aws_iam_policy_document\.([A-Za-z_][A-Za-z0-9_-]*)\.json", policy_ref)
                has_st_via_doc = bool(
                    doc_m
                    and tf_repo_state is not None
                    and (dir_key, doc_m.group(1)) in tf_repo_state["secure_transport_policy_docs"]
                )
                if _has_secure_transport_deny_statement(body) or has_st_via_doc:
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
                        metadata={"resource": f"{res_type}.{res_name}", "tls_policy": "aws:SecureTransport Deny", **cond_meta},
                        context=0,
                    )

        # CloudWatch Log Group / CloudTrail Retention (>= 30 days OR 0 = never expire) (A-3 & R5-33)
        elif res_type in ("aws_cloudwatch_log_group", "aws_cloudtrail"):
            if is_count_zero:
                continue
            if tf_repo_state is not None and res_type == "aws_cloudwatch_log_group":
                tf_repo_state["total_log_groups"] += 1
            ret_raw = top_attrs.get("retention_in_days")
            name_raw = top_attrs.get("name", "")
            nm = re.fullmatch(r'"([^"]+)"', name_raw)
            lg_name = nm.group(1) if nm else res_name
            if ret_raw is not None:
                ret_m = re.fullmatch(r'"?(\d+)"?', ret_raw)
                if ret_m:
                    days = int(ret_m.group(1))
                    if days == 0:
                        collector.add(
                            domain="logging_monitoring",
                            prefix="LOG",
                            control_tags=["audit_logging", "log_retention_configured"],
                            summary=f"Log group retention is defined in IaC (never expire / indefinite: `{lg_name}`).",
                            signal="positive",
                            file_path=rel_path,
                            line_start=start,
                            line_end=end,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={
                                "resource": f"{res_type}.{res_name}",
                                "log_group_name": lg_name,
                                "retention_in_days": 0,
                                "indefinite": True,
                                **cond_meta,
                            },
                            context=0,
                        )
                    elif days < 30:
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
                                **cond_meta,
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
            elif res_type == "aws_cloudwatch_log_group":
                # R7-21: Omitting retention_in_days halts neutrally (like Aurora); provider default (never expire) is not explicitly configured in IaC
                collector.add(
                    domain="logging_monitoring",
                    prefix="LOG",
                    control_tags=["log_retention_omitted"],
                    summary=(
                        f"Log group `{lg_name}` omits `retention_in_days`; "
                        "provider default (never expire) applies."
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
                        "retention_in_days": None,
                        "provider_default": True,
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

        # Security Group Check (aws_security_group + aws_default_security_group) (A-3, R5-37, R6-26)
        elif res_type in ("aws_security_group", "aws_default_security_group"):
            if is_count_zero:
                continue
            if tf_repo_state is not None:
                tf_repo_state["total_security_groups"] += 1
            ingress_blocks = _extract_nested_hcl_blocks(body, "ingress")
            open_findings: list[str] = []
            unresolved_findings: list[str] = []
            non_web_findings: list[str] = []
            icmp_findings: list[str] = []
            sg_used_var_default = False

            if re.search(r'\bdynamic[ \t]+"ingress"[ \t]*\{', body):
                unresolved_findings.append('dynamic "ingress" block')
            if "ingress" in top_attrs:
                unresolved_findings.append("attribute-syntax ingress assignment")

            for ing in ingress_blocks:
                status, detail, used_vd = _inspect_ingress_rule(ing, var_defaults)
                if used_vd:
                    sg_used_var_default = True
                if status == "risk":
                    open_findings.append(detail)
                elif status == "unresolved":
                    unresolved_findings.append(detail)
                elif status == "non_web_open":
                    non_web_findings.append(detail)
                elif status == "icmp_open":
                    icmp_findings.append(detail)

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
            if icmp_findings:
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="NET",
                    control_tags=["unrestricted_icmp_ingress"],
                    summary=(
                        f"Security group `{res_name}` allows {', '.join(icmp_findings)} "
                        "from an open-world CIDR."
                    ),
                    signal="warning",
                    file_path=rel_path,
                    line_start=start,
                    line_end=end,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"resource": f"{res_type}.{res_name}", "exposed": icmp_findings},
                    context=0,
                )
            if (
                not open_findings
                and not unresolved_findings
                and not non_web_findings
                and not icmp_findings
                and ingress_blocks
                and not has_external_sg_rules
            ):
                n_ing = len(ingress_blocks)
                ing_desc = (
                    f"{n_ing} inline ingress block(s) (resolved from variable default)"
                    if sg_used_var_default
                    else f"{n_ing} literal inline ingress block(s)"
                )
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="NET",
                    control_tags=["network_sg_restricted"],
                    summary=(
                        f"Checked {ing_desc} on `{res_name}`: "
                        "no open-world CIDR exposure on ports other than 80/443."
                    ),
                    signal="positive",
                    file_path=rel_path,
                    line_start=start,
                    line_end=end,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={
                        "resource": f"{res_type}.{res_name}",
                        "ingress_count": n_ing,
                        "resolved_from_var_default": sg_used_var_default,
                        **cond_meta,
                    },
                    context=0,
                )

        # Standalone SG ingress rules: detect risks & unresolved (never emit positive network_sg_restricted) (A-3)
        elif res_type in ("aws_security_group_rule", "aws_vpc_security_group_ingress_rule"):
            if is_count_zero:
                continue
            is_ingress = res_type == "aws_vpc_security_group_ingress_rule" or bool(
                re.search(r'\btype[ \t]*=[ \t]*"ingress"', body, re.IGNORECASE)
            )
            if is_ingress:
                status, detail, _ = _inspect_ingress_rule(body, var_defaults)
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
                elif status == "icmp_open":
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="NET",
                        control_tags=["unrestricted_icmp_ingress"],
                        summary=f"Standalone ingress rule `{res_type}.{res_name}` allows {detail} from an open-world CIDR.",
                        signal="warning",
                        file_path=rel_path,
                        line_start=start,
                        line_end=end,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"resource": f"{res_type}.{res_name}", "exposed": [detail]},
                        context=0,
                    )

        # Unsupported GCP/Azure firewall rules halt AP-20 (A-3 & R5-40)
        elif res_type in ("google_compute_firewall", "azurerm_network_security_rule", "azurerm_network_security_group"):
            if is_count_zero:
                continue
            collector.add(
                domain="iac_encryption_infra",
                prefix="NET",
                control_tags=["network_firewall_type_unevaluated", "network_rule_unsupported_type"],
                summary=f"Firewall resource `{res_type}.{res_name}` is not evaluated by AP-20 network firewall rules.",
                signal="warning",
                file_path=rel_path,
                line_start=start,
                line_end=end,
                file_sha256=file_sha256,
                lines=lines,
                metadata={"resource": f"{res_type}.{res_name}", "resource_type": res_type},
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
    # R6-22: Skip MCPB/DXT manifests and non-MCP JSON files whose `tools` array lacks MCP schema/annotation shape
    if "manifest_version" in data or "dxt_version" in data:
        return True
    tools = data.get("tools")
    if not isinstance(tools, list):
        return True
    has_mcp_tool_shape = any(
        isinstance(t, dict)
        and isinstance(t.get("name"), str)
        and ("inputSchema" in t or "annotations" in t or "readOnlyHint" in t or "destructiveHint" in t)
        for t in tools
    )
    if not has_mcp_tool_shape:
        return True

    # Single-pass line lookup map for O(T + L) runtime (A-8)
    name_to_line: dict[str, int] = {}
    for idx, line in enumerate(lines, start=1):
        for nm in re.finditer(r'"name"\s*:\s*"((?:[^"\\]|\\.)*)"', line):
            t_key = nm.group(1)
            if t_key not in name_to_line:
                name_to_line[t_key] = idx

    for tool in tools:
        if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
            continue
        raw_name = tool["name"]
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
    manifest_parse_failed_files: list[str] | None = None,
) -> bool:
    """Extract third-party AI/Cloud/DB/Observability SDKs from dependency manifests (A-12).

    Returns False if a manifest triggers RecursionError / int-limit ValueError (A-9).
    """
    found_in_file: list[tuple[str, int, tuple[str, str, str]]] = []
    seen_pkgs_in_file: set[str] = set()

    # R5-43 & R7-9: Build O(L) section-aware line-number lookup map ONCE (dependency sections only, never description/keywords)
    pkg_line_index: dict[str, int] = {}
    if file_name == "package.json":
        cur_dep_sec = False
        brace_depth = 0
        dep_sec_depth = 0
        for idx, line in enumerate(lines, start=1):
            sec_m = re.search(r'"(dependencies|devDependencies|peerDependencies|optionalDependencies)"\s*:\s*\{', line)
            if sec_m and brace_depth <= 1:
                cur_dep_sec = True
                dep_sec_depth = brace_depth + 1
                # Handle single-line JSON (`{"dependencies":{"openai":"^4.0.0"}}`)
                after_sec = line[sec_m.end() :]
                for inline_k in re.finditer(r'"([^"]+)"\s*:', after_sec):
                    kn = _normalize_pkg_name(inline_k.group(1))
                    if kn and kn not in pkg_line_index:
                        pkg_line_index[kn] = idx
            elif cur_dep_sec and brace_depth == dep_sec_depth:
                km = re.match(r'^\s*"([^"]+)"\s*:', line)
                if km:
                    kn = _normalize_pkg_name(km.group(1))
                    if kn and kn not in pkg_line_index:
                        pkg_line_index[kn] = idx
            # Update brace depth ignoring string contents
            in_s_j = False
            esc_j = False
            for ch_j in line:
                if esc_j:
                    esc_j = False
                    continue
                if ch_j == "\\" and in_s_j:
                    esc_j = True
                elif ch_j == '"':
                    in_s_j = not in_s_j
                elif not in_s_j:
                    if ch_j == "{":
                        brace_depth += 1
                    elif ch_j == "}":
                        brace_depth = max(0, brace_depth - 1)
                        if cur_dep_sec and brace_depth < dep_sec_depth:
                            cur_dep_sec = False
    elif file_name == "pyproject.toml":
        cur_section = ""
        in_dep_array = False
        arr_depth = 0
        for idx, line in enumerate(lines, start=1):
            stripped_t = line.split("#", 1)[0].strip()
            if not stripped_t:
                continue
            hdr_m = re.match(r"^\[([^\[\]]+)\]\s*$", stripped_t)
            if hdr_m:
                cur_section = hdr_m.group(1).strip().strip('"').strip("'").lower()
                in_dep_array = False
                arr_depth = 0
                continue
            is_poetry_dep_table = bool(
                cur_section in ("tool.poetry.dependencies", "tool.poetry.dev-dependencies")
                or re.fullmatch(r"tool\.poetry\.group\.[^.]+\.dependencies", cur_section)
            )
            if is_poetry_dep_table:
                km = re.match(r"""^\s*['"]?([A-Za-z0-9_.-]+)['"]?\s*=""", stripped_t)
                if km:
                    kn = _normalize_pkg_name(km.group(1))
                    if kn and kn not in pkg_line_index:
                        pkg_line_index[kn] = idx
                continue
            # Array-style dependency keys: [project] dependencies, [project.optional-dependencies] *, [dependency-groups] *, [tool.uv] dev-dependencies
            key_m = re.match(r"""^\s*([A-Za-z0-9_.-]+)\s*=\s*(.*)$""", stripped_t)
            if not in_dep_array and key_m:
                k_name = key_m.group(1).lower()
                rhs_t = key_m.group(2)
                is_dep_key = (
                    (cur_section == "project" and k_name == "dependencies")
                    or cur_section in ("project.optional-dependencies", "dependency-groups")
                    or (cur_section == "tool.uv" and k_name == "dev-dependencies")
                )
                if is_dep_key and "[" in rhs_t:
                    in_dep_array = True
                    arr_depth = 0
                    scan_part = rhs_t
                else:
                    continue
            elif in_dep_array:
                scan_part = stripped_t
            else:
                continue

            for qm in re.finditer(r"""['"]([A-Za-z0-9_.-]+)(?:[=<>!~\[\s'"@;]|$)""", scan_part):
                kn = _normalize_pkg_name(qm.group(1))
                if kn and kn not in pkg_line_index:
                    pkg_line_index[kn] = idx
            # Update bracket depth ignoring quoted strings
            in_q_t: str | None = None
            esc_t = False
            for ch_t in scan_part:
                if esc_t:
                    esc_t = False
                    continue
                if in_q_t:
                    if ch_t == "\\" and in_q_t == '"':
                        esc_t = True
                    elif ch_t == in_q_t:
                        in_q_t = None
                else:
                    if ch_t in ('"', "'"):
                        in_q_t = ch_t
                    elif ch_t == "[":
                        arr_depth += 1
                    elif ch_t == "]":
                        arr_depth -= 1
                        if arr_depth <= 0:
                            in_dep_array = False
                            arr_depth = 0

    def _find_pkg_line(raw_pkg: str) -> int:
        hit = pkg_line_index.get(_normalize_pkg_name(raw_pkg))
        if hit is not None:
            return hit
        pat = re.compile(rf'(?:["\']|^)[ \t]*{re.escape(raw_pkg)}(?:[=<>!~\[\s"\'@]|$)', re.IGNORECASE)
        for idx, line in enumerate(lines, start=1):
            if pat.search(line):
                return idx
        return 1

    def _record_manifest_pkg(raw_pkg: str, line_no: int | None = None) -> None:
        if not raw_pkg:
            return
        norm = _normalize_pkg_name(raw_pkg)
        if norm in ("python", ""):
            return
        if norm in _NORM_CATALOG:
            canon_pkg, meta = _NORM_CATALOG[norm]
            if canon_pkg not in seen_pkgs_in_file:
                seen_pkgs_in_file.add(canon_pkg)
                resolved_ln = line_no if line_no is not None else _find_pkg_line(raw_pkg)
                found_in_file.append((canon_pkg, resolved_ln, meta))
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
        except tomllib.TOMLDecodeError as exc:
            if manifest_parse_failed_files is not None and rel_path not in manifest_parse_failed_files:
                manifest_parse_failed_files.append(rel_path)
            collector.add(
                domain="subprocessors",
                prefix="SUB",
                control_tags=["manifest_parse_failed"],
                summary=f"Dependency manifest `{rel_path}` could not be parsed ({type(exc).__name__}); AP-03 halted.",
                signal="warning",
                file_path=rel_path,
                line_start=1,
                line_end=min(len(lines), 5) if lines else 1,
                file_sha256=file_sha256,
                lines=lines,
                metadata={"manifest": file_name, "error": type(exc).__name__},
                context=0,
            )
            return True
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
                p_dev_deps = poetry.get("dev-dependencies")
                if isinstance(p_dev_deps, dict):
                    dep_specs.extend(str(k) for k in p_dev_deps.keys())
                p_groups = poetry.get("group")
                if isinstance(p_groups, dict):
                    for grp in p_groups.values():
                        if isinstance(grp, dict) and isinstance(grp.get("dependencies"), dict):
                            dep_specs.extend(str(k) for k in grp["dependencies"].keys())
            uv_cfg = toml_data.get("tool", {}).get("uv") if isinstance(toml_data.get("tool"), dict) else None
            if isinstance(uv_cfg, dict):
                uv_dev = uv_cfg.get("dev-dependencies")
                if isinstance(uv_dev, list):
                    dep_specs.extend(str(d) for d in uv_dev if isinstance(d, str))

        for spec in dep_specs:
            raw_pkg = _extract_dep_name_from_spec(spec)
            if raw_pkg:
                _record_manifest_pkg(raw_pkg)

    elif file_name == "package.json":
        try:
            data = json.loads(content)
        except json.JSONDecodeError as exc:
            if manifest_parse_failed_files is not None and rel_path not in manifest_parse_failed_files:
                manifest_parse_failed_files.append(rel_path)
            collector.add(
                domain="subprocessors",
                prefix="SUB",
                control_tags=["manifest_parse_failed"],
                summary=f"Dependency manifest `{rel_path}` could not be parsed ({type(exc).__name__}); AP-03 halted.",
                signal="warning",
                file_path=rel_path,
                line_start=1,
                line_end=min(len(lines), 5) if lines else 1,
                file_sha256=file_sha256,
                lines=lines,
                metadata={"manifest": file_name, "error": type(exc).__name__},
                context=0,
            )
            return True
        except (RecursionError, ValueError):
            return False
        deps: dict[str, Any] = {}
        if isinstance(data, dict):
            for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
                sec = data.get(section)
                if isinstance(sec, dict):
                    deps.update(sec)
        for pkg_name in sorted(deps.keys()):
            _record_manifest_pkg(pkg_name)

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


_PEM_BEGIN_RE = re.compile(r"-----BEGIN(?: [A-Z0-9]+)* PRIVATE KEY(?: BLOCK)?-----")
_PEM_END_RE = re.compile(r"-----END(?: [A-Z0-9]+)* PRIVATE KEY(?: BLOCK)?-----")


def _is_secret_bearing_path(rel_path: str) -> bool:
    """R5-50: Identify filenames likely to contain low-entropy secrets whose file_sha256 should be withheld."""
    low_name = Path(rel_path).name.lower()
    if low_name.endswith(".example") or low_name == ".env.example":
        return False
    if low_name.startswith(".env") or low_name.endswith(".env"):
        return True
    if low_name.endswith((".pem", ".key", ".p12", ".pfx", ".asc", ".jks")):
        return True
    if low_name in (".netrc", ".npmrc", ".pypirc", ".htpasswd", ".pgpass", "credentials", "credentials.json"):
        return True
    if "vault_pass" in low_name or low_name.startswith(("id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "credentials")):
        return True
    return False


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
    # R6-38: Detect multi-line PEM/PGP private key ONLY when BEGIN is followed by a plausible body line or END line
    if _PEM_BEGIN_RE.search(content):
        for idx, line in enumerate(lines, start=1):
            if _PEM_BEGIN_RE.search(line):
                has_body_or_end = bool(
                    re.search(r"PRIVATE KEY-----(?:\\n)+[A-Za-z0-9+/=]{20,}", line)
                )
                end_idx = idx
                if not has_body_or_end:
                    for j in range(idx, min(len(lines), idx + 80)):
                        nxt = lines[j].strip()
                        if _PEM_END_RE.search(nxt):
                            has_body_or_end = True
                            end_idx = j + 1
                            break
                        if re.match(r"^[A-Za-z0-9+/=_-]{24,}$", nxt) or re.match(r"^Proc-Type:|^DEK-Info:", nxt):
                            has_body_or_end = True
                            end_idx = max(end_idx, j + 1)
                if not has_body_or_end:
                    continue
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
    is_yaml_file = rel_path.lower().endswith((".yaml", ".yml"))
    is_json_or_ipynb = rel_path.lower().endswith((".json", ".ipynb"))
    allow_semver = Path(rel_path).name.lower() in _SEMVER_EXEMPT_MANIFEST_NAMES
    pending_k8s_secret_name: str | None = None
    detected_secret_lines: set[int] = set()
    wrapped_covered_by_line: dict[int, set[tuple[str, str]]] = {}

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
            allow_semver_exemption=allow_semver,
        )
        # R6-35: Also match unescaped view on .ipynb / .json or lines containing \"
        if (is_json_or_ipynb or '\\"' in line) and not non_production:
            unesc = line.replace('\\"', '"').replace("\\'", "'").replace("\\n", " ")
            extra_pairs = extract_secret_matches(
                unesc,
                high_confidence_only=False,
                allow_unquoted_env=False,
                allow_semver_exemption=allow_semver,
            )
            seen_vals = {v for _, v in matched_pairs}
            for en, ev in extra_pairs:
                if ev not in seen_vals:
                    matched_pairs.append((en, ev))
                    seen_vals.add(ev)

        # R6-40: Detect Kubernetes env `- name: <SECRET_NAME>` / `value: <literal>` pairs in YAML
        if is_yaml_file and not non_production:
            kn_m = re.match(r'^\s*-\s*name\s*:\s*["\']?([A-Za-z0-9_.-]+)["\']?\s*$', line)
            if kn_m:
                cand_k = kn_m.group(1)
                pending_k8s_secret_name = cand_k if _is_secret_env_var_name(cand_k) else None
            elif pending_k8s_secret_name is not None:
                kv_m = re.match(r'^\s*value\s*:\s*["\']?([^\s#\'"]+)["\']?\s*(?:#.*)?$', line)
                if kv_m:
                    k_val = kv_m.group(1).strip()
                    if len(k_val) >= 6 and not _redactor_is_placeholder(k_val, pattern_name="env_secret_assignment") and not k_val.startswith(("${", "{{", "$", "<", "[")):
                        if all(v != k_val for _, v in matched_pairs):
                            matched_pairs.append(("k8s_env_secret", k_val))
                    pending_k8s_secret_name = None
                elif not re.match(r"^\s*(?:#|$)", line):
                    pending_k8s_secret_name = None
        if matched_pairs:
            # R8-19: Deduplicate single-line matches already captured by an immediately preceding wrapped-assignment fact
            covered_on_idx = wrapped_covered_by_line.get(idx)
            if covered_on_idx:
                matched_pairs = [
                    (n, v)
                    for n, v in matched_pairs
                    if (n, v) not in covered_on_idx and n not in {cn for cn, _ in covered_on_idx}
                ]
        if matched_pairs:
            presigned_pairs = [(n, v) for n, v in matched_pairs if n == "aws_presigned_query_secret"]
            hardcoded_pairs = [(n, v) for n, v in matched_pairs if n != "aws_presigned_query_secret"]
            secret_values = list(dict.fromkeys(val for _, val in matched_pairs))

            if hardcoded_pairs:
                matched_types = list(dict.fromkeys(name for name, _ in hardcoded_pairs))
                hits += 1
                detected_secret_lines.add(idx)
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
                    prefix="SEC",
                    control_tags=["presigned_url_signature"],
                    summary=(
                        f"Time-limited presigned URL signature/token parameter detected "
                        f"at `{rel_path}:{idx}` (redacted to ****REDACTED****)."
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
        # R7-26: Detect formatter-wrapped assignments where value is on the next line (line ends with `=`, `:`, `(`, or `\`)
        if not non_production and idx < len(lines) and idx not in detected_secret_lines:
            r_ln = line.rstrip()
            if r_ln.endswith(("=", ":", "(", "\\")):
                next_stripped = lines[idx].lstrip()
                is_next_quoted = next_stripped.startswith(('"', "'", "`"))
                is_next_yaml_val = (
                    is_yaml_file
                    and r_ln.endswith(":")
                    and bool(re.match(r"^[A-Za-z0-9+/=_-]{12,}(?:\s*(?:#.*)?)?$", next_stripped))
                )
                if is_next_quoted or is_next_yaml_val:
                    if r_ln.endswith("("):
                        left_part = r_ln[:-1].rstrip()
                        if not left_part.endswith(("=", ":")):
                            left_part = ""
                    elif r_ln.endswith("\\"):
                        left_part = r_ln[:-1].rstrip()
                    else:
                        left_part = r_ln
                    if left_part:
                        joined_line = f"{left_part} {next_stripped}"
                        wrap_pairs = [
                            (n, v)
                            for n, v in extract_secret_matches(
                                joined_line,
                                high_confidence_only=False,
                                allow_unquoted_env=(is_yaml_file or is_config_file),
                                allow_semver_exemption=allow_semver,
                            )
                            if n != "aws_presigned_query_secret"
                        ]
                        if wrap_pairs:
                            w_types = list(dict.fromkeys(n for n, _ in wrap_pairs))
                            w_vals = list(dict.fromkeys(v for _, v in wrap_pairs))
                            hits += 1
                            detected_secret_lines.add(idx)
                            detected_secret_lines.add(idx + 1)
                            wrapped_covered_by_line.setdefault(idx + 1, set()).update(wrap_pairs)
                            collector.add(
                                domain="iac_encryption_infra",
                                prefix="SEC",
                                control_tags=["hardcoded_secret_detected"],
                                summary=(
                                    f"Potential hardcoded credential pattern ({', '.join(w_types)}) detected "
                                    f"across wrapped lines `{rel_path}:{idx}-{idx + 1}` (redacted to ****REDACTED****)."
                                ),
                                signal="risk",
                                file_path=rel_path,
                                line_start=idx,
                                line_end=idx + 1,
                                file_sha256=file_sha256,
                                lines=lines,
                                metadata={"secret_types": w_types, "non_production": non_production, "multiline_wrapped": True},
                                context=1,
                                explicit_secrets=w_vals,
                                require_redaction=True,
                            )
    return hits


def scan_repository(
    repo_path: str | Path,
    *,
    trust_git: bool = False,
    exclude_paths: Sequence[str | Path] | None = None,
    include_snippets: bool = True,
) -> ScanResult:
    """Deterministically scan a local repository and extract verifiable facts."""
    if not str(repo_path).strip():
        raise ValueError("Target repository path (--repo) must not be empty.")
    root = Path(repo_path).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Target repository path does not exist: {root}")
    if not root.is_dir():
        raise ValueError(f"Target repository path is not a directory: {root}")
    # R9-2: Fail with OSError (CLI exit code 3) if the repository root itself cannot be listed.
    try:
        with os.scandir(root):
            pass
    except OSError as exc:
        raise OSError(f"Target repository directory is not readable: {root} ({exc})") from exc

    excluded_abs_files: set[Path] = set()
    if exclude_paths:
        for ep in exclude_paths:
            try:
                ep_res = Path(ep).resolve()
            except OSError:
                continue
            if ep_res != root and root in ep_res.parents:
                excluded_abs_files.add(ep_res)

    tracked_files: set[str] | None = None
    if trust_git:
        # R5-48: Verify git work tree and tracked file listing (supports worktrees and submodules); fail with exit 3 if unavailable
        wt_proc = _run_safe_git(root, ["rev-parse", "--is-inside-work-tree"])
        if wt_proc is None or wt_proc.returncode != 0 or wt_proc.stdout.decode("utf-8", errors="replace").strip() != "true":
            raise ValueError(
                "--trust-git requires a valid Git work tree and an available `git` executable."
            )
        ls_proc = _run_safe_git(root, ["ls-files", "-z"])
        if ls_proc is None or ls_proc.returncode != 0:
            raise ValueError(
                "--trust-git could not enumerate tracked files via `git ls-files`."
            )
        tracked_files = {
            p for p in ls_proc.stdout.decode("utf-8", errors="replace").split("\x00") if p
        }

    git_commit, git_branch, git_dirty = _get_git_metadata(root, trust_git=trust_git)

    collector = _FactCollector(include_snippets=include_snippets)
    file_hashes: dict[str, str] = {}
    used_display_paths: dict[str, str] = {}
    secret_bearing_files: set[str] = set()
    subprocessors: list[Subprocessor] = []
    imported_prod_sdks: dict[str, tuple[tuple[str, ...], str, int, str, list[str]]] = {}
    prod_py_defs: dict[str, bool] = {}
    prod_py_tool_consts: set[tuple[str, str]] = set()
    prod_py_tool_lists: set[tuple[str, str]] = set()
    tf_repo_state: dict[str, Any] = {
        "has_external_sg_rules": False,
        "s3_buckets": [],
        "pab_covered_s3": set(),
        "account_pab_dirs": set(),
        "sse_kms_covered_s3": set(),
        "sse_any_covered_s3": set(),
        "versioning_enabled_s3": set(),
        "versioning_any_s3": set(),
        "sse_configs": [],
        "pab_configs": [],
        "ver_configs": [],
        "secure_transport_policy_docs": set(),
        "gwlb_names": set(),
        "lb_types": {},
        "var_defaults": {},
        "overridden_vars_global": set(),
        "overridden_vars_by_dir": {},
        "tfvars_parse_failed": False,
        "total_log_groups": 0,
        "total_security_groups": 0,
    }
    pending_tf_files: list[tuple[str, list[str], str, _FactCollector | _RiskOnlyCollector, bool]] = []
    dockerfiles_total = 0

    code_files_scanned: list[tuple[str, str]] = []
    skipped_large_files: list[str] = []
    parse_failed_files: list[str] = []
    prod_parse_failed_files: list[str] = []
    non_prod_parse_failed_files: list[str] = []
    exc_recorded_prod_files: set[str] = set()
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
    total_client_exposed_env_reads = 0
    env_secret_locations: list[tuple[str, int, str, str, list[str]]] = []
    client_exposed_env_locations: list[tuple[str, int, str, str, list[str]]] = []
    non_production_files_skipped = 0
    untracked_files_count = 0
    max_line_chars = 20_000

    # R5-47: Record unreadable directories via os.walk(onerror=...) so AP-04 halts
    def _on_walk_error(err: OSError) -> None:
        raw_fn = getattr(err, "filename", None)
        if raw_fn:
            try:
                rel_err = Path(raw_fn).relative_to(root).as_posix()
            except ValueError:
                rel_err = Path(raw_fn).name
        else:
            rel_err = "<unreadable-directory>"
        disp_err = redact_path_for_output(_sanitize_utf8(rel_err))
        if disp_err not in unreadable_files:
            unreadable_files.append(disp_err)

    all_files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=_on_walk_error):
        clean_dirs: list[str] = []
        for d in sorted(dirnames):
            if d in EXCLUDED_DIRS or d.endswith(".egg-info"):
                excluded_dirs_count += 1
                excluded_dir_names.add(redact_path_for_output(_sanitize_utf8(d)))
                continue
            dpath = Path(dirpath) / d
            try:
                dst = os.lstat(dpath)
            except OSError:
                disp_d = redact_path_for_output(_sanitize_utf8(dpath.relative_to(root).as_posix()))
                if disp_d not in unreadable_files:
                    unreadable_files.append(disp_d)
                continue
            if stat.S_ISLNK(dst.st_mode) or not stat.S_ISDIR(dst.st_mode):
                skipped_non_regular_files += 1
                continue
            clean_dirs.append(d)
        dirnames[:] = clean_dirs
        for fname in sorted(filenames):
            if fname == ".git":
                continue
            fpath = Path(dirpath) / fname
            if excluded_abs_files and fpath in excluded_abs_files:
                continue
            all_files.append(fpath)

    for fpath in all_files:
        collector.reset_file_cache()
        raw_rel_path = fpath.relative_to(root).as_posix()
        base_disp = redact_path_for_output(_sanitize_utf8(raw_rel_path))
        # R6-36: Disambiguate display path collisions so distinct files never overwrite each other in file_hashes
        rel_path = base_disp
        if rel_path in used_display_paths and used_display_paths[rel_path] != raw_rel_path:
            n_col = 2
            while f"{base_disp} [{n_col}]" in used_display_paths:
                n_col += 1
            rel_path = f"{base_disp} [{n_col}]"
        used_display_paths[rel_path] = raw_rel_path
        try:
            st = os.lstat(fpath)
        except OSError:
            if rel_path not in unreadable_files:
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
            if rel_path not in unreadable_files:
                unreadable_files.append(rel_path)
            continue

        # R5-49: Decode BOM UTF-16 files and scan normally; record undecodable UTF-16 as unreadable (halts AP-04)
        if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
            try:
                text = raw.decode("utf-16")
            except UnicodeDecodeError:
                utf16_files_skipped += 1
                if rel_path not in unreadable_files:
                    unreadable_files.append(rel_path)
                continue
        else:
            if _is_probably_binary(raw):
                binary_files_skipped += 1
                continue
            text = raw.decode("utf-8-sig", errors="replace")

        file_sha256 = _sha256_bytes(raw)
        if _is_secret_bearing_path(raw_rel_path):
            secret_bearing_files.add(rel_path)
        file_hashes[rel_path] = file_sha256
        manifest_raw_entries.append((os.fsencode(raw_rel_path), file_sha256))

        # Split strictly on LF/CRLF/CR; truncate ultra-long lines (>20k chars) for regex safety (A-7)
        raw_lines = _split_lines_strict(text)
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
                    secret_bearing_files.add(rel_path)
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
        is_non_prod = _is_non_production_path(raw_rel_path)
        is_untracked = tracked_files is not None and raw_rel_path not in tracked_files
        if is_untracked:
            untracked_files_count += 1
        exclude_positive = is_non_prod or is_untracked

        # Secret scan across every scanned text file (high-confidence keys only in non-prod paths)
        file_secret_hits = _scan_hardcoded_secrets(
            rel_path, safe_text, lines, file_sha256, collector, non_production=is_non_prod
        )
        total_hardcoded_secrets += file_secret_hits
        if file_secret_hits > 0:
            secret_bearing_files.add(rel_path)

        # Jidoka isolation: on non-production paths or untracked/ignored files (--trust-git),
        # suppress positive/info compliance facts while STILL running risk checks.
        active_collector: _FactCollector | _RiskOnlyCollector = (
            _RiskOnlyCollector(collector, non_production=is_non_prod, untracked=is_untracked)
            if exclude_positive
            else collector
        )
        if is_non_prod:
            non_production_files_skipped += 1

        def _record_parse_failure(exc: Exception | None = None, *, extra_tags: Sequence[str] = ()) -> None:
            if rel_path not in parse_failed_files:
                parse_failed_files.append(rel_path)
            if exclude_positive:
                if rel_path not in non_prod_parse_failed_files:
                    non_prod_parse_failed_files.append(rel_path)
            else:
                if rel_path not in prod_parse_failed_files:
                    prod_parse_failed_files.append(rel_path)
            if exc is not None:
                exc_name = type(exc).__name__
                tags_err = (
                    list(dict.fromkeys(["python_parse_failed", "file_analysis_failed", *extra_tags]))
                    if not exclude_positive
                    else ["non_prod_parse_failed"]
                )
                if not exclude_positive:
                    exc_recorded_prod_files.add(rel_path)
                collector.add(
                    domain="mcp_agent_tools",
                    prefix="ERR",
                    control_tags=tags_err,
                    summary=f"File analysis failed on `{rel_path}` ({exc_name}); scan continued.",
                    signal="warning",
                    file_path=rel_path,
                    line_start=1,
                    line_end=1,
                    file_sha256=file_sha256,
                    lines=[],
                    metadata={"exception_type": exc_name, "non_production": is_non_prod},
                    context=0,
                    snippet_override="",
                )

        # Python AST analysis (R5-12 & R5-22: per-file exception guard + prod/non-prod separation)
        if suffix == ".py":
            try:
                counts = _analyze_python_file(
                    rel_path,
                    text,
                    lines,
                    file_sha256,
                    active_collector,
                    imported_sdks=None if exclude_positive else imported_prod_sdks,
                    prod_py_defs=None if exclude_positive else prod_py_defs,
                    prod_py_tool_consts=None if exclude_positive else prod_py_tool_consts,
                    prod_py_tool_lists=None if exclude_positive else prod_py_tool_lists,
                    env_secret_locations=None if exclude_positive else env_secret_locations,
                    client_exposed_env_locations=None if exclude_positive else client_exposed_env_locations,
                )
            except Exception as exc:
                _record_parse_failure(exc)
            else:
                if counts["parse_failed"]:
                    _record_parse_failure()
                else:
                    if not exclude_positive:
                        code_files_scanned.append((rel_path, file_sha256))
                        total_env_secret_reads += counts["env_secret_reads"]
                        total_client_exposed_env_reads += counts.get("client_exposed_env_reads", 0)
                total_dangerous_exec += counts["dangerous_exec"]
                total_exec_incomplete += counts.get("exec_incomplete", 0)

        # TypeScript / JavaScript analysis
        elif suffix in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"):
            try:
                counts = _analyze_js_ts_file(
                    rel_path,
                    text,
                    lines,
                    file_sha256,
                    active_collector,
                    imported_sdks=None if exclude_positive else imported_prod_sdks,
                    env_secret_locations=None if exclude_positive else env_secret_locations,
                    client_exposed_env_locations=None if exclude_positive else client_exposed_env_locations,
                )
            except Exception as exc:
                _record_parse_failure(exc)
            else:
                if not exclude_positive:
                    code_files_scanned.append((rel_path, file_sha256))
                    total_env_secret_reads += counts["env_secret_reads"]
                    total_client_exposed_env_reads += counts.get("client_exposed_env_reads", 0)
                total_dangerous_exec += counts["dangerous_exec"]
                total_exec_incomplete += counts.get("exec_incomplete", 0)

        # Dockerfile / Containerfile analysis (A-4, R7-30)
        elif _is_dockerfile_name(fname):
            low_fname = fname.lower()
            should_analyze_df = True
            if low_fname.endswith(_FROM_REQUIRED_DOCKERFILE_EXTS):
                should_analyze_df = any(
                    re.match(r"^\s*FROM(?:\s|$)", (ln.lstrip("\ufeff") if i == 0 else ln), re.IGNORECASE)
                    for i, ln in enumerate(lines)
                )
            if should_analyze_df:
                if not exclude_positive:
                    dockerfiles_total += 1
                try:
                    _analyze_dockerfile(rel_path, lines, file_sha256, active_collector)
                except Exception as exc:
                    _record_parse_failure(exc, extra_tags=("dockerfile_parse_incomplete",))

        # Terraform analysis (.tf buffered for 2-pass cross-file var/policy resolution; .tfvars overrides; .tf.json unsupported) (S-4, R5-34, R5-37, R6-26)
        elif suffix == ".tf":
            pending_tf_files.append((rel_path, lines, file_sha256, active_collector, exclude_positive))
        elif fname.lower().endswith(".tfvars"):
            try:
                clean_tv, tv_uc, tv_uh = _strip_hcl_comments(text)
                tv_names, tv_err = _extract_tfvars_var_names(clean_tv)
                if tv_uc or tv_uh or tv_err:
                    tf_repo_state["tfvars_parse_failed"] = True
                else:
                    tf_repo_state["overridden_vars_global"].update(tv_names)
            except Exception:
                tf_repo_state["tfvars_parse_failed"] = True
        elif fname.lower().endswith(".tfvars.json"):
            try:
                tv_data = json.loads(text)
                if isinstance(tv_data, dict):
                    tf_repo_state["overridden_vars_global"].update(
                        str(k) for k in tv_data.keys() if isinstance(k, str)
                    )
                else:
                    tf_repo_state["tfvars_parse_failed"] = True
            except Exception:
                tf_repo_state["tfvars_parse_failed"] = True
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
            try:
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
                        manifest_parse_failed_files=parse_failed_files,
                    )
                else:
                    ok = _analyze_json_mcp_file(rel_path, text, lines, file_sha256, collector)
                if not ok:
                    _record_parse_failure()
            except Exception as exc:
                _record_parse_failure(exc)

        # Python dependency manifests (tracked production only)
        elif not exclude_positive and (
            fname in ("requirements.txt", "pyproject.toml")
            or (fname.startswith("requirements") and fname.endswith(".txt"))
        ):
            try:
                ok = _extract_subprocessors_from_manifest(
                    rel_path,
                    fname,
                    text,
                    lines,
                    file_sha256,
                    subprocessors,
                    collector,
                    unclassified_pkgs=unclassified_manifest_pkgs,
                    manifest_parse_failed_files=parse_failed_files,
                )
                if not ok:
                    _record_parse_failure()
            except Exception as exc:
                _record_parse_failure(exc)

    # Two-pass Terraform analysis so same-directory variables.tf and aws_iam_policy_document resolve in any filename order
    for tf_rel, tf_lines, tf_sha, tf_col, tf_excl in pending_tf_files:
        if not tf_excl:
            try:
                _precollect_terraform_context(tf_rel, tf_lines, tf_repo_state)
            except Exception:
                pass
    for tf_rel, tf_lines, tf_sha, tf_col, tf_excl in pending_tf_files:
        try:
            _analyze_terraform_file(
                tf_rel,
                tf_lines,
                tf_sha,
                tf_col,
                tf_repo_state=None if tf_excl else tf_repo_state,
            )
        except Exception as exc:
            parse_failed_files.append(tf_rel)
            if tf_excl:
                non_prod_parse_failed_files.append(tf_rel)
            else:
                prod_parse_failed_files.append(tf_rel)
            exc_name = type(exc).__name__
            collector.add(
                domain="iac_encryption_infra",
                prefix="ERR",
                control_tags=["terraform_parse_incomplete"] if not tf_excl else ["non_prod_parse_failed"],
                summary=f"File analysis failed on `{tf_rel}` ({exc_name}); scan continued.",
                signal="warning",
                file_path=tf_rel,
                line_start=1,
                line_end=1,
                file_sha256=tf_sha,
                lines=[],
                metadata={"exception_type": exc_name, "non_production": tf_excl},
                context=0,
                snippet_override="",
            )

    # R10-19 & R11-10 post-pass: clear tentative `mcp_tool_count_unresolved` facts for imported symbols unambiguously resolved to a scanned prod `Tool(...)` constant or static tool list
    if prod_py_tool_consts or prod_py_tool_lists:
        kept_facts: list[Fact] = []
        for fact in collector.facts:
            if "mcp_tool_count_unresolved" in fact.control_tags and "candidate_tool_const_sym" in fact.metadata:
                c_mod = str(fact.metadata.get("candidate_tool_const_mod", ""))
                c_sym = str(fact.metadata.get("candidate_tool_const_sym", ""))
                matches = [
                    mod for mod, sym in prod_py_tool_consts
                    if sym == c_sym and (not c_mod or mod == c_mod or mod.endswith("." + c_mod))
                ]
                if len(matches) == 1:
                    continue
            if "mcp_tool_count_unresolved" in fact.control_tags and "candidate_tool_list_sym" in fact.metadata:
                c_mod = str(fact.metadata.get("candidate_tool_list_mod", ""))
                c_sym = str(fact.metadata.get("candidate_tool_list_sym", ""))
                matches = [
                    mod for mod, sym in prod_py_tool_lists
                    if sym == c_sym and (not c_mod or mod == c_mod or mod.endswith("." + c_mod))
                ]
                if len(matches) == 1:
                    continue
            kept_facts.append(fact)
        collector.facts = kept_facts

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

    # A-3 post-pass: repo-wide external SG rules or SG Terraform modules suppress positive inline network_sg_restricted
    if tf_repo_state["has_external_sg_rules"]:
        for fact in collector.facts:
            if "network_sg_restricted" in fact.control_tags:
                fact.control_tags = ["network_sg_external_rules_present"]
                fact.signal = "info"
                fact.summary += " (Standalone SG rule resources or SG Terraform modules exist elsewhere in the repository.)"

    # S-5, R5-29, R5-30, R5-33, R8-10, R9-4 post-pass: directory-scoped S3 PAB, SSE-KMS, and partial versioning checks
    tf_s3_buckets_versioned_count = 0
    if tf_repo_state["s3_buckets"]:
        pab_covered: set[tuple[str, str]] = tf_repo_state["pab_covered_s3"]
        account_pab_dirs: set[str] = tf_repo_state["account_pab_dirs"]
        sse_any: set[tuple[str, str]] = tf_repo_state["sse_any_covered_s3"]
        ver_enabled: set[tuple[str, str]] = tf_repo_state["versioning_enabled_s3"]
        ver_any: set[tuple[str, str]] = tf_repo_state["versioning_any_s3"]

        allow_idx0_map: dict[tuple[str, str], bool] = tf_repo_state.get("s3_bucket_allow_idx0", {})
        all_bucket_expected: set[tuple[str, str]] = set()
        for b_dir, b_res_name, b_lit_name, *_ in tf_repo_state["s3_buckets"]:
            for attr in ("id", "bucket", "arn"):
                all_bucket_expected.add((b_dir, f"aws_s3_bucket.{b_res_name}.{attr}"))
                if allow_idx0_map.get((b_dir, b_res_name), False):
                    all_bucket_expected.add((b_dir, f"aws_s3_bucket.{b_res_name}[0].{attr}"))
            if b_lit_name:
                all_bucket_expected.add((b_dir, f'"{b_lit_name}"'))
                all_bucket_expected.add((b_dir, b_lit_name))

        unmatched_sse = [
            cfg for cfg in tf_repo_state.get("sse_configs", [])
            if (cfg[0], cfg[1]) not in all_bucket_expected and _is_unmatchable_s3_bucket_expr(cfg[1])
        ]
        unmatched_pab = [
            cfg for cfg in tf_repo_state.get("pab_configs", [])
            if (cfg[0], cfg[1]) not in all_bucket_expected and _is_unmatchable_s3_bucket_expr(cfg[1])
        ]
        unmatched_ver = [
            cfg for cfg in tf_repo_state.get("ver_configs", [])
            if (cfg[0], cfg[1]) not in all_bucket_expected and _is_unmatchable_s3_bucket_expr(cfg[1])
        ]

        has_uncovered_pab = False
        has_uncovered_sse = False
        has_uncovered_ver = False

        for b_dir, b_res_name, b_lit_name, b_rel, b_start, b_end, b_sha, b_lines in tf_repo_state["s3_buckets"]:
            expected_refs = {
                f"aws_s3_bucket.{b_res_name}.id",
                f"aws_s3_bucket.{b_res_name}.bucket",
                f"aws_s3_bucket.{b_res_name}.arn",
            }
            if allow_idx0_map.get((b_dir, b_res_name), False):
                expected_refs.add(f"aws_s3_bucket.{b_res_name}[0].id")
                expected_refs.add(f"aws_s3_bucket.{b_res_name}[0].bucket")
                expected_refs.add(f"aws_s3_bucket.{b_res_name}[0].arn")
            if b_lit_name:
                expected_refs.add(f'"{b_lit_name}"')
                expected_refs.add(b_lit_name)

            # R5-29 & R9-4: Directory-scoped S3 Public Access Block check
            if b_dir not in account_pab_dirs and not any((b_dir, ref) in pab_covered for ref in expected_refs):
                has_uncovered_pab = True
                if not unmatched_pab:
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="IAC",
                        control_tags=["public_access_bucket_uncovered"],
                        summary=f"S3 bucket `aws_s3_bucket.{b_res_name}` has no matching complete `aws_s3_bucket_public_access_block` in `{b_dir or '.'}`.",
                        signal="warning",
                        file_path=b_rel,
                        line_start=b_start,
                        line_end=b_end,
                        file_sha256=b_sha,
                        lines=b_lines,
                        metadata={"resource": f"aws_s3_bucket.{b_res_name}"},
                        context=0,
                    )

            # R5-30 & R9-4: Directory-scoped S3 SSE-KMS configuration check
            if not any((b_dir, ref) in sse_any for ref in expected_refs):
                has_uncovered_sse = True
                if not unmatched_sse:
                    collector.add(
                        domain="iac_encryption_infra",
                        prefix="IAC",
                        control_tags=["storage_unencrypted_at_rest"],
                        summary=(
                            f"S3 bucket `aws_s3_bucket.{b_res_name}` has no matching "
                            "`aws_s3_bucket_server_side_encryption_configuration` (defaults to SSE-S3, not KMS)."
                        ),
                        signal="warning",
                        file_path=b_rel,
                        line_start=b_start,
                        line_end=b_end,
                        file_sha256=b_sha,
                        lines=b_lines,
                        metadata={"resource": f"aws_s3_bucket.{b_res_name}", "resource_type": "aws_s3_bucket"},
                        context=0,
                    )

            # R5-33, R8-10, R9-4: Partial S3 versioning check + count of scanned aws_s3_bucket resources with versioning enabled
            if any((b_dir, ref) in ver_enabled for ref in expected_refs):
                tf_s3_buckets_versioned_count += 1
            elif ver_enabled and not any((b_dir, ref) in ver_any for ref in expected_refs):
                has_uncovered_ver = True
                if not unmatched_ver:
                    collector.add(
                        domain="logging_monitoring",
                        prefix="BKP",
                        control_tags=["versioning_disabled"],
                        summary=f"S3 bucket `aws_s3_bucket.{b_res_name}` has no matching `aws_s3_bucket_versioning` configuration.",
                        signal="warning",
                        file_path=b_rel,
                        line_start=b_start,
                        line_end=b_end,
                        file_sha256=b_sha,
                        lines=b_lines,
                        metadata={"resource": f"aws_s3_bucket.{b_res_name}", "status": "missing"},
                        context=0,
                    )

        if has_uncovered_sse and unmatched_sse:
            for _, cfg_ref, cfg_type, cfg_name, cfg_rel, cfg_s, cfg_e, cfg_sha, cfg_lines in unmatched_sse:
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="IAC",
                    control_tags=["s3_encryption_bucket_unmatched"],
                    summary=(
                        f"S3 server-side encryption resource `{cfg_type}.{cfg_name}` references its bucket "
                        f"through `{cfg_ref}`, which could not be matched to a bucket statically."
                    ),
                    signal="warning",
                    file_path=cfg_rel,
                    line_start=cfg_s,
                    line_end=cfg_e,
                    file_sha256=cfg_sha,
                    lines=cfg_lines,
                    metadata={"resource": f"{cfg_type}.{cfg_name}", "bucket_ref": cfg_ref},
                    context=0,
                )
        if has_uncovered_pab and unmatched_pab:
            for _, cfg_ref, cfg_type, cfg_name, cfg_rel, cfg_s, cfg_e, cfg_sha, cfg_lines in unmatched_pab:
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="IAC",
                    control_tags=["s3_pab_bucket_unmatched"],
                    summary=(
                        f"S3 Public Access Block resource `{cfg_type}.{cfg_name}` references its bucket "
                        f"through `{cfg_ref}`, which could not be matched to a bucket statically."
                    ),
                    signal="warning",
                    file_path=cfg_rel,
                    line_start=cfg_s,
                    line_end=cfg_e,
                    file_sha256=cfg_sha,
                    lines=cfg_lines,
                    metadata={"resource": f"{cfg_type}.{cfg_name}", "bucket_ref": cfg_ref},
                    context=0,
                )
        if has_uncovered_ver and unmatched_ver:
            for _, cfg_ref, cfg_type, cfg_name, cfg_rel, cfg_s, cfg_e, cfg_sha, cfg_lines in unmatched_ver:
                collector.add(
                    domain="logging_monitoring",
                    prefix="BKP",
                    control_tags=["s3_versioning_bucket_unmatched"],
                    summary=(
                        f"S3 versioning resource `{cfg_type}.{cfg_name}` references its bucket "
                        f"through `{cfg_ref}`, which could not be matched to a bucket statically."
                    ),
                    signal="warning",
                    file_path=cfg_rel,
                    line_start=cfg_s,
                    line_end=cfg_e,
                    file_sha256=cfg_sha,
                    lines=cfg_lines,
                    metadata={"resource": f"{cfg_type}.{cfg_name}", "bucket_ref": cfg_ref},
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
    # omitted if any production file failed to parse or had incomplete execution analysis (R5-22)
    if (
        len(code_files_scanned) > 0
        and total_dangerous_exec == 0
        and len(prod_parse_failed_files) == 0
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
    elif prod_parse_failed_files:
        # R9-19: Emit scan-level parse-failure fact ONLY for files not already represented by a file-level ERR fact
        syntax_only_failed = [p for p in prod_parse_failed_files if p not in exc_recorded_prod_files]
        if syntax_only_failed:
            preview = ", ".join(syntax_only_failed[:5]) + (
                f" (+{len(syntax_only_failed) - 5} more)" if len(syntax_only_failed) > 5 else ""
            )
            collector.add(
                domain="mcp_agent_tools",
                prefix="AST",
                control_tags=["python_parse_failed"],
                summary=(
                    f"{len(syntax_only_failed)} production file(s) failed parsing or analysis ({preview}); "
                    "affected checks halted."
                ),
                signal="warning",
                file_path="",
                line_start=0,
                line_end=0,
                file_sha256=manifest_sha256,
                lines=[],
                metadata={
                    "scan_level": True,
                    "parse_failed_files": syntax_only_failed[:20],
                    "parse_failed_files_count": len(syntax_only_failed),
                    "manifest_sha256": manifest_sha256,
                },
                context=0,
                snippet_override="",
            )

    # Scan-level secret hygiene fact + up to 10 concrete file:line lookup citations (R5-4)
    if total_hardcoded_secrets == 0 and total_env_secret_reads > 0 and len(code_files_scanned) > 0:
        dedup_env_locs: list[tuple[str, int, str, str, list[str]]] = []
        seen_env_loc: set[tuple[str, int, str]] = set()
        for loc_path, loc_line, var_name, loc_sha, loc_lines in env_secret_locations:
            ek = (loc_path, loc_line, var_name)
            if ek not in seen_env_loc:
                seen_env_loc.add(ek)
                dedup_env_locs.append((loc_path, loc_line, var_name, loc_sha, loc_lines))
        for loc_path, loc_line, var_name, loc_sha, loc_lines in dedup_env_locs[:10]:
            collector.add(
                domain="secret_management",
                prefix="SEC",
                control_tags=["secret_management_env_lookup"],
                summary=f"Runtime environment secret lookup `{var_name}`.",
                signal="positive",
                file_path=loc_path,
                line_start=loc_line,
                line_end=loc_line,
                file_sha256=loc_sha,
                lines=loc_lines,
                metadata={"env_var": var_name},
                context=1,
            )
        remaining_env_locs = max(0, len(dedup_env_locs) - 10)
        collector.add(
            domain="secret_management",
            prefix="SEC",
            control_tags=["secret_management_env_only"],
            summary=(
                f"No hardcoded credential patterns matched across {len(file_hashes)} scanned files, "
                f"with {total_env_secret_reads} environment/secrets-manager lookups"
                + (f" ({remaining_env_locs} additional lookup(s) beyond top 10 cited)" if remaining_env_locs else "")
                + "."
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
                "remaining_env_lookups_count": remaining_env_locs,
                "skipped_large_files_count": len(skipped_large_files),
                "manifest_sha256": manifest_sha256,
            },
            context=0,
            snippet_override="",
        )
    elif total_hardcoded_secrets == 0 and total_env_secret_reads == 0 and total_client_exposed_env_reads > 0:
        for loc_path, loc_line, var_name, loc_sha, loc_lines in client_exposed_env_locations[:5]:
            collector.add(
                domain="secret_management",
                prefix="SEC",
                control_tags=["client_exposed_env_only"],
                summary=(
                    f"Client-exposed build-time variable `{var_name}` is inlined into the browser bundle "
                    "and is not counted as server-side secret loading."
                ),
                signal="info",
                file_path=loc_path,
                line_start=loc_line,
                line_end=loc_line,
                file_sha256=loc_sha,
                lines=loc_lines,
                metadata={"env_var": var_name, "client_exposed": True},
                context=1,
            )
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

    # R5-50: Withhold file_sha256 for secret-bearing files (manifest_sha256 still covers raw hashes)
    if secret_bearing_files:
        for sb_path in secret_bearing_files:
            if sb_path in file_hashes:
                file_hashes[sb_path] = _WITHHELD_HASH_LABEL
        for f in collector.facts:
            if f.file_path in secret_bearing_files:
                f.file_sha256 = _WITHHELD_HASH_LABEL
        for s in unique_subprocessors:
            if s.file_path in secret_bearing_files:
                s.file_sha256 = _WITHHELD_HASH_LABEL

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
            "files_scanned": len(manifest_raw_entries),
            "manifest_sha256": manifest_sha256,
        },
        file_hashes=file_hashes,
        subprocessors=unique_subprocessors,
        facts=collector.facts,
        stats={
            "total_facts": len(collector.facts),
            "facts_by_domain": facts_by_domain,
            "subprocessors_count": len(unique_subprocessors),
            "distinct_sdk_packages_count": len({s.package.lower() for s in unique_subprocessors}),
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
            "tf_log_groups_total": tf_repo_state["total_log_groups"],
            "tf_security_groups_total": tf_repo_state["total_security_groups"],
            "tf_s3_buckets_total": len(tf_repo_state["s3_buckets"]),
            "tf_s3_buckets_versioned_count": tf_s3_buckets_versioned_count,
            "dockerfiles_total": dockerfiles_total,
        },
    )
