"""Deterministic static fact extractor for local Git repositories.

Zero Code Retention: operates 100% locally on disk, produces structured AST/IaC/manifest
facts with SHA-256 hashes and line numbers, and redacts any secret patterns from snippets.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from aegis_prep import __version__
from aegis_prep.models import Fact, ScanResult, Subprocessor
from aegis_prep.redactor import (
    detect_high_confidence_secret_matches,
    detect_secret_matches,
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
# (to prevent test fixtures, examples, benchmarks, or docs from earning false VERIFIED verdicts).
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


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _get_git_metadata(repo_path: Path) -> tuple[str, str]:
    """Return (commit_hash, branch_name) for repo_path, or fallback labels if unavailable."""
    commit = "UNTRACKED_NO_GIT"
    branch = "N/A"
    try:
        res = subprocess.run(
            ["git", "-C", str(repo_path), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if res.returncode == 0 and res.stdout.strip():
            commit = res.stdout.strip()
        br = subprocess.run(
            ["git", "-C", str(repo_path), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if br.returncode == 0 and br.stdout.strip():
            branch = br.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return commit, branch


def _is_probably_binary(raw: bytes) -> bool:
    if b"\x00" in raw[:8192]:
        return True
    return False


def _extract_snippet(lines: list[str], line_start: int, line_end: int, context: int = 2) -> tuple[str, int]:
    """Extract a 1-indexed line range with small context window and redact all secrets."""
    idx_start = max(0, line_start - 1 - context)
    idx_end = min(len(lines), line_end + context)
    numbered = [f"{i + 1:>4} | {lines[i]}" for i in range(idx_start, idx_end)]
    raw_snippet = "\n".join(numbered)
    return redact_text(raw_snippet)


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
    ) -> Fact:
        self._counters[prefix] = self._counters.get(prefix, 0) + 1
        fact_id = f"FACT-{prefix}-{self._counters[prefix]:03d}"
        safe_summary, summary_redactions = redact_text(summary)
        redacted_snippet, snippet_redactions = _extract_snippet(lines, line_start, line_end, context=context)
        redactions = summary_redactions + snippet_redactions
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


def _get_call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _get_call_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _literal_bool(node: ast.AST | None) -> bool | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, bool):
        return node.value
    return None


def _literal_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _analyze_python_file(
    rel_path: str,
    content: str,
    lines: list[str],
    file_sha256: str,
    collector: _FactCollector,
) -> dict[str, int]:
    """Deterministic Python AST analyzer for LLM SDKs, MCP tools, dangerous exec, and auth."""
    counters = {"dangerous_exec": 0, "env_secret_reads": 0}
    try:
        tree = ast.parse(content, filename=rel_path)
    except SyntaxError:
        return counters

    imported_modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_modules.add(alias.name.split(".")[0])
                imported_modules.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_modules.add(node.module.split(".")[0])
            imported_modules.add(node.module)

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
                headers_src = ast.unparse(kw_map["default_headers"]) if "default_headers" in kw_map else ""
                has_zdr_header = any(
                    tok in headers_src.lower() for tok in ("zdr", "zero-data-retention", "x-openai-zdr")
                )
                tags = ["llm_sdk_detected", "openai_sdk"]
                summary = f"OpenAI SDK client initialized via `{call_name}()`."
                if has_zdr_header:
                    tags.extend(["zero_data_retention", "llm_training_opt_out"])
                    summary += " Zero Data Retention header configured on client."
                else:
                    tags.append("llm_direct_commercial_without_zdr")
                collector.add(
                    domain="llm_ai_sdk",
                    prefix="LLM",
                    control_tags=tags,
                    summary=summary,
                    signal="positive" if has_zdr_header else "info",
                    file_path=rel_path,
                    line_start=lineno,
                    line_end=end_lineno,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"provider": "openai", "call": call_name, "zdr_header": has_zdr_header},
                )

            elif call_name in ("AzureOpenAI", "AsyncAzureOpenAI", "openai.AzureOpenAI"):
                collector.add(
                    domain="llm_ai_sdk",
                    prefix="LLM",
                    control_tags=["llm_sdk_detected", "enterprise_ai_endpoint", "llm_training_opt_out", "azure_openai"],
                    summary=f"Enterprise Azure OpenAI client initialized via `{call_name}()`.",
                    signal="positive",
                    file_path=rel_path,
                    line_start=lineno,
                    line_end=end_lineno,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"provider": "azure_openai", "call": call_name},
                )

            elif call_name in ("Anthropic", "AsyncAnthropic", "anthropic.Anthropic", "anthropic.AsyncAnthropic"):
                headers_src = ast.unparse(kw_map["default_headers"]) if "default_headers" in kw_map else ""
                has_zdr = "zero-data-retention" in headers_src.lower() or "zdr" in headers_src.lower()
                tags = ["llm_sdk_detected", "anthropic_sdk"]
                summary = f"Anthropic SDK client initialized via `{call_name}()`."
                if has_zdr:
                    tags.extend(["zero_data_retention", "llm_training_opt_out"])
                    summary += " Zero Data Retention header present."
                else:
                    tags.append("llm_direct_commercial_without_zdr")
                collector.add(
                    domain="llm_ai_sdk",
                    prefix="LLM",
                    control_tags=tags,
                    summary=summary,
                    signal="positive" if has_zdr else "info",
                    file_path=rel_path,
                    line_start=lineno,
                    line_end=end_lineno,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"provider": "anthropic", "call": call_name, "zdr_header": has_zdr},
                )

            elif call_name in ("genai.Client", "google.genai.Client") or low_name.endswith("vertexai.init"):
                is_vertex = _literal_bool(kw_map.get("vertexai")) is True or "vertexai" in low_name
                tags = ["llm_sdk_detected", "google_genai_sdk"]
                summary = f"Google GenAI client initialized via `{call_name}()`."
                if is_vertex:
                    tags.extend(["enterprise_ai_endpoint", "zero_data_retention", "llm_training_opt_out"])
                    summary = f"Google Cloud Vertex AI enterprise endpoint configured via `{call_name}()` (enterprise data governance / no training on customer prompts)."
                else:
                    tags.append("llm_direct_commercial_without_zdr")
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
                collector.add(
                    domain="llm_ai_sdk",
                    prefix="LLM",
                    control_tags=["llm_sdk_detected", prov_tag, "llm_direct_commercial_without_zdr"],
                    summary=f"{label} LLM client initialized via `{call_name}()` (direct commercial endpoint without explicit ZDR).",
                    signal="info",
                    file_path=rel_path,
                    line_start=lineno,
                    line_end=end_lineno,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"provider": prov, "call": call_name},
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
                        control_tags=["llm_sdk_detected", "enterprise_ai_endpoint", "zero_data_retention", "llm_training_opt_out", "aws_bedrock"],
                        summary=f"AWS Bedrock enterprise AI runtime client initialized via `boto3.client('{service_name}')` (customer prompts excluded from base model training).",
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
                extra_headers_src = ast.unparse(kw_map["extra_headers"]) if "extra_headers" in kw_map else ""
                has_zdr = "zdr" in extra_headers_src.lower() or "zero-data-retention" in extra_headers_src.lower()
                if store_val is False or has_zdr:
                    collector.add(
                        domain="llm_ai_sdk",
                        prefix="LLM",
                        control_tags=["llm_training_opt_out", "zero_data_retention", "llm_inference_call"],
                        summary=f"LLM inference call `{call_name}()` explicitly enforces data storage opt-out (`store=False` / ZDR header).",
                        signal="positive",
                        file_path=rel_path,
                        line_start=lineno,
                        line_end=end_lineno,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"call": call_name, "store": store_val, "zdr_header": has_zdr},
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
            is_mcp_tool_call = call_name in ("Tool", "types.Tool", "ToolAnnotations", "types.ToolAnnotations")
            if not is_mcp_tool_call and call_name.endswith(".tool"):
                receiver = call_name.rsplit(".", 1)[0].lower()
                mcp_kw_present = bool(
                    {"annotations", "inputSchema", "input_schema", "readOnlyHint", "destructiveHint", "read_only_hint", "destructive_hint"}
                    & set(kw_map.keys())
                )
                receiver_is_mcp = any(tok in receiver for tok in ("mcp", "server", "fastmcp"))
                is_mcp_tool_call = receiver_is_mcp or mcp_kw_present or ("mcp" in imported_modules and bool(node.args or kw_map))

            if is_mcp_tool_call:
                ro = _literal_bool(kw_map.get("readOnlyHint"))
                if ro is None:
                    ro = _literal_bool(kw_map.get("read_only_hint"))
                destr = _literal_bool(kw_map.get("destructiveHint"))
                if destr is None:
                    destr = _literal_bool(kw_map.get("destructive_hint"))
                has_schema = "inputSchema" in kw_map or "input_schema" in kw_map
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

            # --- Dangerous Execution Primitives ---
            is_dangerous = False
            danger_reason = ""
            if call_name in ("eval", "exec", "compile", "os.system", "os.popen", "pickle.loads", "pickle.load"):
                is_dangerous = True
                danger_reason = f"Unsafe dynamic execution or deserialization primitive `{call_name}()` detected."
            elif call_name in (
                "subprocess.run",
                "subprocess.Popen",
                "subprocess.call",
                "subprocess.check_output",
                "subprocess.check_call",
            ):
                shell_true = _literal_bool(kw_map.get("shell")) is True
                cmd_arg = node.args[0] if node.args else kw_map.get("args")
                is_literal_argv_list = isinstance(cmd_arg, (ast.List, ast.Tuple)) and not shell_true
                if is_literal_argv_list:
                    collector.add(
                        domain="mcp_agent_tools",
                        prefix="SUBP",
                        control_tags=["subprocess_parameterized"],
                        summary=f"Parameterized non-shell subprocess call `{call_name}([...])` detected (`shell=False`).",
                        signal="warning",
                        file_path=rel_path,
                        line_start=lineno,
                        line_end=end_lineno,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"call": call_name, "shell": False, "parameterized": True},
                    )
                else:
                    is_dangerous = True
                    danger_reason = (
                        f"Subprocess execution `{call_name}()` detected"
                        + (
                            " with `shell=True` (high command-injection risk)."
                            if shell_true
                            else " with dynamic non-list command arguments."
                        )
                    )
            elif call_name == "yaml.load" and "Loader" not in kw_map:
                is_dangerous = True
                danger_reason = "Unsafe `yaml.load()` without explicit SafeLoader."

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
                    metadata={"call": call_name},
                )

            # --- Authentication & RBAC Detection ---
            if call_name in (
                "OAuth2PasswordBearer",
                "HTTPBearer",
                "jwt.decode",
                "jose.jwt.decode",
                "PyJWT.decode",
            ) or low_name.endswith(".jwt.decode"):
                key = ("auth", lineno)
                if key not in seen_keys:
                    seen_keys.add(key)
                    call_src = ast.unparse(node) if "decode" in low_name else ""
                    insecure_jwt = bool(
                        "decode" in low_name
                        and (
                            re.search(r"""['"]verify_signature['"]\s*:\s*False\b""", call_src)
                            or re.search(r"\bverify\s*=\s*False\b", call_src)
                            or re.search(r"""algorithms\s*=\s*\[[^\]]*['"]none['"]""", call_src, re.IGNORECASE)
                        )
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
                            summary=f"Token-based authentication enforced using `{call_name}()`.",
                            signal="positive",
                            file_path=rel_path,
                            line_start=lineno,
                            line_end=end_lineno,
                            file_sha256=file_sha256,
                            lines=lines,
                            metadata={"mechanism": call_name},
                        )

            if any(tok in low_name for tok in ("require_role", "require_permission", "check_role", "rolechecker")):
                key = ("rbac", lineno)
                if key not in seen_keys:
                    seen_keys.add(key)
                    collector.add(
                        domain="auth_access_control",
                        prefix="IAM",
                        control_tags=["rbac_enforced"],
                        summary=f"Role-Based Access Control (RBAC) dependency `{call_name}()` applied.",
                        signal="positive",
                        file_path=rel_path,
                        line_start=lineno,
                        line_end=end_lineno,
                        file_sha256=file_sha256,
                        lines=lines,
                        metadata={"rbac_call": call_name},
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
            if call_name in ("os.getenv", "os.environ.get"):
                arg0 = _literal_str(node.args[0]) if node.args else ""
                if arg0 and any(k in arg0.upper() for k in ("KEY", "SECRET", "TOKEN", "PASSWORD")):
                    counters["env_secret_reads"] += 1

        # 2. Analyze Function Definitions (RBAC helpers, MCP decorated tools)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            low_fn = node.name.lower()
            if any(tok in low_fn for tok in ("require_role", "check_role", "require_permission", "enforce_rbac")):
                key = ("rbac_def", lineno)
                if key not in seen_keys:
                    seen_keys.add(key)
                    collector.add(
                        domain="auth_access_control",
                        prefix="IAM",
                        control_tags=["rbac_enforced"],
                        summary=f"RBAC authorization guard function `{node.name}()` implemented.",
                        signal="positive",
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
                has_schema = "inputSchema" in kv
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

    # Check HSTS header and structured audit logging patterns in Python file
    for idx, line in enumerate(lines, start=1):
        if "Strict-Transport-Security" in line:
            collector.add(
                domain="iac_encryption_infra",
                prefix="TLS",
                control_tags=["encryption_in_transit", "tls_enforced", "hsts_header"],
                summary="HTTP Strict-Transport-Security (HSTS) response header configured.",
                signal="positive",
                file_path=rel_path,
                line_start=idx,
                line_end=idx,
                file_sha256=file_sha256,
                lines=lines,
                metadata={"header": "Strict-Transport-Security"},
            )
            break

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

    return counters


def _analyze_js_ts_file(
    rel_path: str,
    content: str,
    lines: list[str],
    file_sha256: str,
    collector: _FactCollector,
) -> dict[str, int]:
    """Deterministic TypeScript/JavaScript static analyzer for MCP tools, LLM SDKs, and RCE primitives."""
    counters = {"dangerous_exec": 0, "env_secret_reads": 0}
    has_child_process = bool(re.search(r"""['"](?:node:)?child_process['"]""", content))
    seen_keys: set[tuple[str, int]] = set()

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
            ["llm_sdk_detected", "enterprise_ai_endpoint", "llm_training_opt_out", "azure_openai"],
            "Enterprise Azure OpenAI TypeScript/JS client initialized via `new AzureOpenAI()`.",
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
            "Google GenAI TypeScript/JS client initialized via `new GoogleGenAI()`.",
        ),
        (
            "aws_bedrock",
            re.compile(r"\bnew\s+BedrockRuntimeClient\s*\("),
            ["llm_sdk_detected", "enterprise_ai_endpoint", "zero_data_retention", "llm_training_opt_out", "aws_bedrock"],
            "AWS Bedrock Runtime TypeScript/JS client initialized via `new BedrockRuntimeClient()`.",
        ),
    )

    for idx, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("//", "*", "/*")):
            continue

        for provider, pat, base_tags, summary in sdk_patterns:
            if pat.search(stripped):
                window = "\n".join(lines[max(0, idx - 1) : min(len(lines), idx + 8)]).lower()
                tags = list(base_tags)
                full_summary = summary
                has_zdr = provider in ("openai", "anthropic") and any(
                    tok in window for tok in ("zdr", "zero-data-retention", "x-openai-zdr")
                )
                if has_zdr:
                    tags.extend(["zero_data_retention", "llm_training_opt_out"])
                    full_summary += " Zero Data Retention header configured on client."
                elif provider in ("openai", "anthropic", "google_genai"):
                    tags.append("llm_direct_commercial_without_zdr")
                collector.add(
                    domain="llm_ai_sdk",
                    prefix="LLM",
                    control_tags=tags,
                    summary=full_summary,
                    signal="positive" if (has_zdr or provider in ("azure_openai", "aws_bedrock")) else "info",
                    file_path=rel_path,
                    line_start=idx,
                    line_end=min(len(lines), idx + 2),
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"provider": provider, "language": "ts_js", "zdr_header": has_zdr},
                )

        # Inference calls with explicit store: false / store: true
        if re.search(r"\.(?:responses|completions|messages)\.(?:create)\s*\(", stripped):
            window = "\n".join(lines[max(0, idx - 1) : min(len(lines), idx + 10)])
            if re.search(r"\bstore\s*:\s*false\b", window):
                collector.add(
                    domain="llm_ai_sdk",
                    prefix="LLM",
                    control_tags=["llm_training_opt_out", "zero_data_retention", "llm_inference_call"],
                    summary="TypeScript/JS LLM inference call explicitly disables upstream storage (`store: false`).",
                    signal="positive",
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

        # Dangerous dynamic execution / child_process shell execution
        danger_reason = ""
        if re.search(r"(?<![.\w])eval\s*\(", stripped):
            danger_reason = "Unsafe dynamic execution primitive `eval()` detected in TypeScript/JS."
        elif re.search(r"\bnew\s+Function\s*\(", stripped):
            danger_reason = "Unsafe dynamic code execution `new Function()` detected in TypeScript/JS."
        elif has_child_process and re.search(r"\b(?:execSync|execFileSync)\s*\(", stripped):
            danger_reason = "Synchronous child process execution (`execSync`/`execFileSync`) detected in TypeScript/JS."
        elif has_child_process and re.search(r"(?<![.\w])(?:child_process\.)?exec\s*\(", stripped):
            danger_reason = "Shell command execution `child_process.exec()` detected in TypeScript/JS."
        elif has_child_process and re.search(r"\bspawn(?:Sync)?\s*\(", stripped):
            win = "\n".join(lines[max(0, idx - 1) : min(len(lines), idx + 5)])
            if re.search(r"\bshell\s*:\s*true\b", win):
                danger_reason = "Child process `spawn()` with `shell: true` detected in TypeScript/JS."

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

    if reg_lines:
        for reg_idx in reg_lines:
            # Inspect local context around registerTool() (covers inline config objects & file-scoped const config)
            win_start = max(0, reg_idx - 25) if len(reg_lines) == 1 else max(0, reg_idx - 2)
            win_end = min(len(lines), reg_idx + 25)
            window = "\n".join(lines[win_start:win_end])

            has_schema = bool(re.search(r"\binputSchema\s*:", window))
            ro_m = re.search(r"\breadOnlyHint\s*:\s*(true|false)\b", window)
            destr_m = re.search(r"\bdestructiveHint\s*:\s*(true|false)\b", window)
            ro = (ro_m.group(1) == "true") if ro_m else None
            destr = (destr_m.group(1) == "true") if destr_m else None

            name_m = re.search(r"(?:registerTool|\.tool)\s*\(\s*['\"]([^'\"]+)['\"]", lines[reg_idx - 1])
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
                    line_end=min(len(lines), reg_idx + 6),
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
        has_schema = bool(re.search(r"\binputSchema\s*:", window))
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

    return counters


def _analyze_dockerfile(
    rel_path: str,
    lines: list[str],
    file_sha256: str,
    collector: _FactCollector,
) -> None:
    """Analyze Dockerfile for pinned base images, non-root execution, and healthchecks."""
    from_entries: list[tuple[int, str, bool]] = []  # (line_no, image, is_internal_stage_ref)
    defined_stages: set[str] = set()
    user_lines: list[tuple[int, str]] = []

    for idx, raw_line in enumerate(lines, start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        upper = stripped.upper()
        if upper.startswith("FROM "):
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
                user_lines.append((idx, parts[1]))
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
        tag_part = image.split(":", 1)[1] if ":" in image else ""
        has_explicit_tag = (
            bool(tag_part)
            and tag_part.lower() != "latest"
            and any(ch.isdigit() for ch in tag_part)
        )
        if is_scratch or has_digest or has_explicit_tag:
            collector.add(
                domain="iac_encryption_infra",
                prefix="INF",
                control_tags=["container_image_pinned"],
                summary=f"Container base image `{image}` is pinned to an explicit version tag/digest (not `:latest`).",
                signal="positive",
                file_path=rel_path,
                line_start=idx,
                line_end=idx,
                file_sha256=file_sha256,
                lines=lines,
                metadata={"image": image, "pinned_digest": has_digest},
            )
        else:
            collector.add(
                domain="iac_encryption_infra",
                prefix="INF",
                control_tags=["container_image_unpinned"],
                summary=f"Container base image `{image}` uses floating `:latest` or omits an immutable version tag.",
                signal="warning",
                file_path=rel_path,
                line_start=idx,
                line_end=idx,
                file_sha256=file_sha256,
                lines=lines,
                metadata={"image": image},
            )

    if user_lines:
        final_idx, final_user = user_lines[-1]
        if final_user.lower() in ("root", "0", "0:0"):
            collector.add(
                domain="iac_encryption_infra",
                prefix="INF",
                control_tags=["container_runs_as_root"],
                summary=f"Dockerfile final USER directive runs container as root (`USER {final_user}`).",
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
                summary=f"Container executes as non-root OS user (`USER {final_user}`).",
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
            summary="Dockerfile does not specify a non-root `USER` directive (defaults to root).",
            signal="risk",
            file_path=rel_path,
            line_start=from_entries[-1][0],
            line_end=len(lines),
            file_sha256=file_sha256,
            lines=lines,
            metadata={"user": "root (implicit)"},
        )


def _find_tf_blocks(lines: list[str]) -> list[tuple[str, str, int, int, str]]:
    """Lightweight Terraform HCL block splitter returning (resource_type, resource_name, start, end, body)."""
    blocks: list[tuple[str, str, int, int, str]] = []
    header_re = re.compile(r'^\s*resource\s+"([^"]+)"\s+"([^"]+)"\s*\{')
    i = 0
    n = len(lines)
    while i < n:
        m = header_re.match(lines[i])
        if m:
            res_type, res_name = m.group(1), m.group(2)
            start = i + 1
            depth = lines[i].count("{") - lines[i].count("}")
            j = i + 1
            while j < n and depth > 0:
                depth += lines[j].count("{") - lines[j].count("}")
                j += 1
            end = j
            body = "\n".join(lines[i:end])
            blocks.append((res_type, res_name, start, end, body))
            i = end
        else:
            i += 1
    return blocks


def _analyze_terraform_file(
    rel_path: str,
    lines: list[str],
    file_sha256: str,
    collector: _FactCollector,
) -> None:
    """Analyze Terraform HCL files for KMS encryption, TLS, log retention, public access block, backups, SGs."""
    blocks = _find_tf_blocks(lines)

    for res_type, res_name, start, end, body in blocks:
        # KMS Key & Rotation
        if res_type in ("aws_kms_key", "google_kms_crypto_key", "azurerm_key_vault_key"):
            tags = ["encryption_at_rest", "kms_managed_key"]
            rot_enabled = bool(re.search(r"enable_key_rotation\s*=\s*true", body)) or bool(
                re.search(r"rotation_period\s*=", body)
            )
            summary = f"Cloud KMS key resource `{res_type}.{res_name}` defined for encryption at rest."
            if rot_enabled:
                tags.append("kms_key_rotation")
                summary += " Automatic cryptographic key rotation enabled."
            collector.add(
                domain="iac_encryption_infra",
                prefix="IAC",
                control_tags=tags,
                summary=summary,
                signal="positive",
                file_path=rel_path,
                line_start=start,
                line_end=end,
                file_sha256=file_sha256,
                lines=lines,
                metadata={"resource": f"{res_type}.{res_name}", "key_rotation": rot_enabled},
                context=0,
            )

        # S3 Encryption at Rest
        elif res_type == "aws_s3_bucket_server_side_encryption_configuration":
            algo_m = re.search(r'sse_algorithm\s*=\s*"([^"]+)"', body)
            algo = algo_m.group(1) if algo_m else "configured"
            collector.add(
                domain="iac_encryption_infra",
                prefix="IAC",
                control_tags=["encryption_at_rest", "s3_encryption"],
                summary=f"S3 server-side encryption `{res_name}` enforces `{algo}` encryption at rest.",
                signal="positive",
                file_path=rel_path,
                line_start=start,
                line_end=end,
                file_sha256=file_sha256,
                lines=lines,
                metadata={"resource": f"{res_type}.{res_name}", "algorithm": algo},
                context=0,
            )

        # RDS / DB Encryption & Backups
        elif res_type in ("aws_db_instance", "aws_rds_cluster", "google_sql_database_instance"):
            if re.search(r"storage_encrypted\s*=\s*true", body):
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="IAC",
                    control_tags=["encryption_at_rest", "db_encryption"],
                    summary=f"Managed database `{res_type}.{res_name}` enforces `storage_encrypted = true`.",
                    signal="positive",
                    file_path=rel_path,
                    line_start=start,
                    line_end=end,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"resource": f"{res_type}.{res_name}"},
                    context=0,
                )
            bak_m = re.search(r"backup_retention_period\s*=\s*(\d+)", body)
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
                re.search(rf"{flag}\s*=\s*true", body)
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
            if re.search(r'status\s*=\s*"Enabled"', body):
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

        # CloudWatch Log Group / CloudTrail Retention
        elif res_type in ("aws_cloudwatch_log_group", "aws_cloudtrail"):
            ret_m = re.search(r"retention_in_days\s*=\s*(\d+)", body)
            tags = ["audit_logging"]
            if ret_m:
                days = int(ret_m.group(1))
                tags.append("log_retention_configured")
                summary = f"Log group `{res_type}.{res_name}` configured with explicit {days}-day retention policy."
            else:
                days = None
                summary = f"Audit logging resource `{res_type}.{res_name}` provisioned in IaC."
            collector.add(
                domain="logging_monitoring",
                prefix="LOG",
                control_tags=tags,
                summary=summary,
                signal="positive",
                file_path=rel_path,
                line_start=start,
                line_end=end,
                file_sha256=file_sha256,
                lines=lines,
                metadata={"resource": f"{res_type}.{res_name}", "retention_in_days": days},
                context=0,
            )

        # Security Group Check
        elif res_type == "aws_security_group":
            has_open_cidr = "0.0.0.0/0" in body or "::/0" in body
            admin_port = re.search(r"(?:from_port|to_port)\s*=\s*(22|3389|5432|3306)\b", body)
            if has_open_cidr and admin_port:
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="NET",
                    control_tags=["unrestricted_admin_ingress"],
                    summary=f"Security group `{res_name}` exposes administrative/DB port {admin_port.group(1)} to `0.0.0.0/0`.",
                    signal="risk",
                    file_path=rel_path,
                    line_start=start,
                    line_end=end,
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"resource": f"{res_type}.{res_name}", "port": int(admin_port.group(1))},
                    context=0,
                )
            else:
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="NET",
                    control_tags=["network_sg_restricted"],
                    summary=f"Security group `{res_name}` restricts ingress without exposing SSH/DB ports to `0.0.0.0/0`.",
                    signal="positive",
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
        has_schema = isinstance(tool.get("inputSchema"), dict)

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
    # Check multi-line PEM block first (even in non-production files)
    if "PRIVATE KEY-----" in content:
        for idx, line in enumerate(lines, start=1):
            if "PRIVATE KEY-----" in line:
                hits += 1
                collector.add(
                    domain="iac_encryption_infra",
                    prefix="SEC",
                    control_tags=["hardcoded_secret_detected"],
                    summary="Hardcoded PEM private key material detected in repository file (automatically redacted in report).",
                    signal="risk",
                    file_path=rel_path,
                    line_start=idx,
                    line_end=min(len(lines), idx + 3),
                    file_sha256=file_sha256,
                    lines=lines,
                    metadata={"secret_types": ["pem_private_key"], "non_production": non_production},
                    context=1,
                )
                break

    matcher = detect_high_confidence_secret_matches if non_production else detect_secret_matches
    for idx, line in enumerate(lines, start=1):
        if "PRIVATE KEY-----" in line:
            continue
        matched_types = matcher(line)
        if matched_types:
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
            )
    return hits


def scan_repository(repo_path: str | Path) -> ScanResult:
    """Deterministically scan a local repository and extract verifiable facts."""
    root = Path(repo_path).resolve()
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"Target repository directory does not exist: {root}")

    git_commit, git_branch = _get_git_metadata(root)
    collector = _FactCollector()
    file_hashes: dict[str, str] = {}
    subprocessors: list[Subprocessor] = []

    code_files_scanned: list[tuple[str, str]] = []
    skipped_large_files: list[str] = []
    total_dangerous_exec = 0
    total_hardcoded_secrets = 0
    total_env_secret_reads = 0
    non_production_files_skipped = 0

    all_files: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDED_DIRS and not d.endswith(".egg-info"))
        for fname in sorted(filenames):
            all_files.append(Path(dirpath) / fname)

    for fpath in all_files:
        try:
            st = fpath.stat()
        except OSError:
            continue
        if st.st_size > MAX_FILE_BYTES:
            skipped_large_files.append(fpath.relative_to(root).as_posix())
            continue
        try:
            raw = fpath.read_bytes()
        except OSError:
            continue
        if _is_probably_binary(raw):
            continue

        rel_path = fpath.relative_to(root).as_posix()
        file_sha256 = _sha256_bytes(raw)
        file_hashes[rel_path] = file_sha256

        text = raw.decode("utf-8", errors="replace")
        lines = text.splitlines()
        fname = fpath.name
        suffix = fpath.suffix.lower()
        is_non_prod = _is_non_production_path(rel_path)

        # Secret scan across every scanned text file (high-confidence keys only in non-prod paths)
        total_hardcoded_secrets += _scan_hardcoded_secrets(
            rel_path, text, lines, file_sha256, collector, non_production=is_non_prod
        )

        # Jidoka isolation: NEVER extract positive compliance facts from tests/, examples/, docs/, evals/, fixtures/
        if is_non_prod:
            non_production_files_skipped += 1
            continue

        # Python AST analysis
        if suffix == ".py":
            code_files_scanned.append((rel_path, file_sha256))
            counts = _analyze_python_file(rel_path, text, lines, file_sha256, collector)
            total_dangerous_exec += counts["dangerous_exec"]
            total_env_secret_reads += counts["env_secret_reads"]

        # TypeScript / JavaScript analysis
        elif suffix in (".ts", ".tsx", ".js", ".mjs", ".cjs"):
            code_files_scanned.append((rel_path, file_sha256))
            counts = _analyze_js_ts_file(rel_path, text, lines, file_sha256, collector)
            total_dangerous_exec += counts["dangerous_exec"]
            total_env_secret_reads += counts["env_secret_reads"]

        # Dockerfile analysis
        elif fname == "Dockerfile" or fname.startswith("Dockerfile.") or suffix == ".dockerfile":
            _analyze_dockerfile(rel_path, lines, file_sha256, collector)

        # Terraform analysis
        elif suffix == ".tf":
            _analyze_terraform_file(rel_path, lines, file_sha256, collector)

        # JSON MCP / package.json analysis
        elif suffix == ".json":
            if fname == "package.json":
                _extract_subprocessors_from_manifest(
                    rel_path, fname, text, lines, file_sha256, subprocessors, collector
                )
            else:
                _analyze_json_mcp_file(rel_path, text, lines, file_sha256, collector)

        # Python dependency manifests
        elif fname in ("requirements.txt", "pyproject.toml") or (
            fname.startswith("requirements") and fname.endswith(".txt")
        ):
            _extract_subprocessors_from_manifest(
                rel_path, fname, text, lines, file_sha256, subprocessors, collector
            )

    # Compute deterministic manifest SHA-256 over all scanned file hashes
    manifest_payload = "\n".join(f"{p}:{file_hashes[p]}" for p in sorted(file_hashes.keys()))
    manifest_sha256 = _sha256_text(manifest_payload)

    # Prefer a clean non-risk production code file as the deterministic repo-wide anchor
    risk_files = {f.file_path for f in collector.facts if f.signal == "risk"}
    clean_anchor = next(
        ((p, h) for p, h in code_files_scanned if p not in risk_files),
        code_files_scanned[0] if code_files_scanned else None,
    )

    # Repo-wide AST/static negative verification: no dangerous dynamic execution primitives found
    if clean_anchor and total_dangerous_exec == 0:
        anchor_path, anchor_sha = clean_anchor
        collector.add(
            domain="mcp_agent_tools",
            prefix="AST",
            control_tags=["no_dangerous_exec_detected"],
            summary=(
                f"Static code scan across {len(code_files_scanned)} production source files found 0 unsafe "
                f"dynamic execution primitives (`eval`, `exec`, `subprocess` with `shell=True`/dynamic args, `os.system`, `pickle.loads`, `child_process`)."
            ),
            signal="positive",
            file_path=anchor_path,
            line_start=1,
            line_end=1,
            file_sha256=anchor_sha,
            lines=[f"# Repo-wide static verification across {len(code_files_scanned)} production files (manifest {manifest_sha256[:16]})"],
            metadata={"code_files_audited": len(code_files_scanned), "manifest_sha256": manifest_sha256},
            context=0,
        )

    # Repo-wide secret hygiene fact when env vars are used and zero hardcoded secrets were detected
    if total_hardcoded_secrets == 0 and total_env_secret_reads > 0 and clean_anchor:
        anchor_path, anchor_sha = clean_anchor
        collector.add(
            domain="iac_encryption_infra",
            prefix="SEC",
            control_tags=["secret_management_env_only"],
            summary=(
                f"Static secret scan across {len(file_hashes)} files detected 0 hardcoded credentials "
                f"and {total_env_secret_reads} environment/secrets-manager lookups."
                + (
                    f" ({len(skipped_large_files)} file(s) >2 MiB skipped; inspect stats.)"
                    if skipped_large_files
                    else ""
                )
            ),
            signal="positive",
            file_path=anchor_path,
            line_start=1,
            line_end=1,
            file_sha256=anchor_sha,
            lines=[f"# Secret hygiene audit: 0 hardcoded secrets across {len(file_hashes)} files"],
            metadata={
                "files_audited": len(file_hashes),
                "env_secret_reads": total_env_secret_reads,
                "skipped_large_files_count": len(skipped_large_files),
            },
            context=0,
        )

    # Deduplicate subprocessors by (vendor, package, file_path)
    seen_sub: set[tuple[str, str, str]] = set()
    unique_subprocessors: list[Subprocessor] = []
    for sub in subprocessors:
        key = (sub.vendor, sub.package, sub.file_path)
        if key not in seen_sub:
            seen_sub.add(key)
            unique_subprocessors.append(sub)

    facts_by_domain: dict[str, int] = {}
    for f in collector.facts:
        facts_by_domain[f.domain] = facts_by_domain.get(f.domain, 0) + 1

    return ScanResult(
        schema_version="1.0.0",
        tool={
            "name": "aegis-prep",
            "version": __version__,
            "mode": "deterministic_static_analysis",
            "zero_code_retention": True,
        },
        scanned_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        repository={
            "name": root.name,
            "git_commit": git_commit,
            "git_branch": git_branch,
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
            "skipped_large_files_count": len(skipped_large_files),
            "skipped_large_files": skipped_large_files[:20],
        },
    )
