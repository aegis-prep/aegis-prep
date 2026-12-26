"""Unit tests for deterministic AST, IaC, Dockerfile, MCP, and subprocessor extraction."""

from __future__ import annotations

from pathlib import Path

from aegis_prep.extractor import scan_repository

FIXTURE_REPO = Path(__file__).resolve().parent.parent / "fixtures" / "sample_ai_saas"


def test_scan_fixture_repository_extracts_core_domains() -> None:
    result = scan_repository(FIXTURE_REPO)

    assert result.tool["zero_code_retention"] is True
    assert result.repository["files_scanned"] >= 8
    assert len(result.repository["manifest_sha256"]) == 64

    all_tags = {tag for f in result.facts for tag in f.control_tags}
    # LLM / AI SDK & ZDR
    assert "llm_training_opt_out" in all_tags
    assert "zero_data_retention" in all_tags
    assert "enterprise_ai_endpoint" in all_tags
    # MCP tool boundaries & clean AST exec scan
    assert "mcp_input_schema" in all_tags
    assert "mcp_tool_annotations" in all_tags
    assert "no_dangerous_exec_detected" in all_tags
    # IaC & Dockerfile & IAM & Logging
    assert "kms_key_rotation" in all_tags
    assert "s3_encryption" in all_tags
    assert "public_access_blocked" in all_tags
    assert "tls_enforced" in all_tags
    assert "container_non_root" in all_tags
    assert "container_image_pinned" in all_tags
    assert "auth_jwt_oauth" in all_tags
    assert "rbac_enforced" in all_tags
    assert "log_retention_configured" in all_tags
    assert "backup_configured" in all_tags
    # Intentional hardcoded fixture secret detected & redacted
    assert "hardcoded_secret_detected" in all_tags
    assert result.stats["total_redactions_applied"] >= 1

    # Subprocessors extracted from both requirements.txt and package.json
    vendors = {s.vendor for s in result.subprocessors}
    assert "OpenAI" in vendors
    assert "Anthropic" in vendors
    assert "Stripe" in vendors
    assert "Supabase" in vendors

    # Ensure raw synthetic secret NEVER leaks into any fact snippet or summary
    forbidden = "sk-proj-syntheticTestFixtureSecretValue9876543210abcdef"
    for fact in result.facts:
        assert forbidden not in fact.redacted_snippet
        assert forbidden not in fact.summary


def test_deterministic_manifest_hash_and_exclusions(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "ignored.js").write_text("eval('bad')\n", encoding="utf-8")
    (tmp_path / ".venv").mkdir()
    (tmp_path / ".venv" / "ignored.py").write_text("eval('bad')\n", encoding="utf-8")

    res1 = scan_repository(tmp_path)
    res2 = scan_repository(tmp_path)

    assert res1.repository["manifest_sha256"] == res2.repository["manifest_sha256"]
    assert res1.repository["files_scanned"] == 1
    assert "node_modules/ignored.js" not in res1.file_hashes
    assert ".venv/ignored.py" not in res1.file_hashes


def test_dangerous_execution_and_root_container_risks_detected(tmp_path: Path) -> None:
    (tmp_path / "unsafe.py").write_text(
        "import subprocess\ndef run(cmd):\n    return subprocess.run(cmd, shell=True)\n",
        encoding="utf-8",
    )
    (tmp_path / "Dockerfile").write_text(
        "FROM python:latest\nWORKDIR /app\nCMD ['python', 'unsafe.py']\n",
        encoding="utf-8",
    )

    res = scan_repository(tmp_path)
    tags = {tag for f in res.facts for tag in f.control_tags}
    assert "dangerous_execution" in tags
    assert "no_dangerous_exec_detected" not in tags
    assert "container_runs_as_root" in tags
    assert "container_image_unpinned" in tags


def test_non_production_paths_do_not_produce_compliance_facts_but_catch_real_leaks(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_azure.py").write_text(
        "from openai import AzureOpenAI\nclient = AzureOpenAI()\n",
        encoding="utf-8",
    )
    (tmp_path / "examples").mkdir()
    (tmp_path / "examples" / "Dockerfile").write_text(
        "FROM python:3.12-slim\nUSER appuser\n",
        encoding="utf-8",
    )
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "README.md").write_text(
        "export LANGCHAIN_API_KEY=replace_with_api_key_value\n",
        encoding="utf-8",
    )
    (tmp_path / "tests" / "leaked_fixture.py").write_text(
        'BAD = "sk-proj-leakedTestRealFormatSecret1234567890"\n',
        encoding="utf-8",
    )

    res = scan_repository(tmp_path)
    tags = {tag for f in res.facts for tag in f.control_tags}
    assert "enterprise_ai_endpoint" not in tags
    assert "llm_training_opt_out" not in tags
    assert "container_non_root" not in tags
    assert "container_image_pinned" not in tags
    # High-confidence real secret leaked in tests/ MUST still be caught & redacted
    assert "hardcoded_secret_detected" in tags
    sec_facts = [f for f in res.facts if "hardcoded_secret_detected" in f.control_tags]
    assert all(f.file_path == "tests/leaked_fixture.py" for f in sec_facts)
    assert all("sk-proj-leakedTestRealFormatSecret1234567890" not in f.redacted_snippet for f in sec_facts)


def test_dockerfile_multistage_aliases_and_platform_flag(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text(
        "FROM --platform=$BUILDPLATFORM python:3.14-slim-bookworm AS install-browser\n"
        "FROM install-browser AS app-builder\n"
        "FROM app-builder AS runtime\n"
        "USER appuser\n",
        encoding="utf-8",
    )
    res = scan_repository(tmp_path)
    tags = {tag for f in res.facts for tag in f.control_tags}
    assert "container_image_pinned" in tags
    assert "container_image_unpinned" not in tags
    assert "container_non_root" in tags


def test_dockerfile_floating_flavor_tag_flagged_unpinned(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text(
        "FROM node:slim AS builder\nUSER node\n",
        encoding="utf-8",
    )
    res = scan_repository(tmp_path)
    tags = {tag for f in res.facts for tag in f.control_tags}
    assert "container_image_unpinned" in tags
    assert "container_image_pinned" not in tags


def test_python_mcp_snake_case_annotations_and_non_mcp_tool_guard(tmp_path: Path) -> None:
    (tmp_path / "mcp_server.py").write_text(
        "from mcp.types import ToolAnnotations\n"
        "@server.tool(\n"
        '    name="fetch",\n'
        "    annotations=ToolAnnotations(read_only_hint=True, destructive_hint=False),\n"
        ")\n"
        "async def fetch(url: str) -> str:\n"
        "    return url\n",
        encoding="utf-8",
    )
    (tmp_path / "viz.py").write_text(
        "def draw(node_ids):\n"
        "    return node_ids.tool()\n",
        encoding="utf-8",
    )
    res = scan_repository(tmp_path)
    mcp_facts = [f for f in res.facts if f.domain == "mcp_agent_tools"]
    assert all(f.file_path != "viz.py" for f in mcp_facts)
    tags = {tag for f in mcp_facts for tag in f.control_tags}
    assert "mcp_tool_annotations" in tags
    assert "mcp_readonly_boundary" in tags
    assert "mcp_non_destructive_declared" in tags


def test_typescript_mcp_llm_and_subprocessor_extraction(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        '{"dependencies": {"@modelcontextprotocol/server": "^2.0.0", "openai": "^4.0.0"}}\n',
        encoding="utf-8",
    )
    (tmp_path / "echo.ts").write_text(
        'import { McpServer } from "@modelcontextprotocol/server";\n'
        "const config = {\n"
        '  title: "Echo",\n'
        "  inputSchema: EchoSchema,\n"
        "  annotations: {\n"
        "    readOnlyHint: true,\n"
        "    destructiveHint: false,\n"
        "  },\n"
        "};\n"
        "export const register = (server: McpServer) => {\n"
        '  server.registerTool("echo", config, async (args) => args);\n'
        "};\n",
        encoding="utf-8",
    )
    (tmp_path / "llm.ts").write_text(
        'import OpenAI from "openai";\n'
        "const client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });\n"
        "const resp = await client.responses.create({ model: 'gpt-4.1', input: 'hi', store: false });\n",
        encoding="utf-8",
    )
    res = scan_repository(tmp_path)
    tags = {tag for f in res.facts for tag in f.control_tags}
    vendors = {s.vendor for s in res.subprocessors}
    assert "Model Context Protocol SDK" in vendors
    assert "OpenAI" in vendors
    assert "mcp_tool_defined" in tags
    assert "mcp_input_schema" in tags
    assert "mcp_tool_annotations" in tags
    assert "mcp_readonly_boundary" in tags
    assert "llm_sdk_detected" in tags
    assert "llm_training_opt_out" in tags


def test_langchain_and_litellm_python_sdk_extraction(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text(
        "langchain-openai>=1.0.0\nlitellm>=1.71.0\ntavily-python>=0.7.0\n",
        encoding="utf-8",
    )
    (tmp_path / "providers.py").write_text(
        "from langchain_openai import ChatOpenAI, AzureChatOpenAI\n"
        "from langchain_aws import ChatBedrock\n"
        "a = ChatOpenAI(model='gpt-4o')\n"
        "b = AzureChatOpenAI(deployment_name='prod')\n"
        "c = ChatBedrock(model_id='anthropic.claude-3')\n",
        encoding="utf-8",
    )
    res = scan_repository(tmp_path)
    tags = {tag for f in res.facts for tag in f.control_tags}
    vendors = {s.vendor for s in res.subprocessors}
    assert "OpenAI" in vendors
    assert "LiteLLM" in vendors
    assert "Tavily" in vendors
    assert "llm_sdk_detected" in tags
    assert "enterprise_ai_endpoint" in tags
    # Multi-provider ChatBedrock/AzureChatOpenAI without explicit ZDR should not blindly claim llm_training_opt_out
    assert "llm_training_opt_out" not in tags
    # Direct commercial ChatOpenAI without ZDR MUST emit llm_direct_commercial_without_zdr
    assert "llm_direct_commercial_without_zdr" in tags


def test_insecure_jwt_decode_flagged_as_risk(tmp_path: Path) -> None:
    (tmp_path / "auth.py").write_text(
        "import jwt\n"
        "def bad_verify(token):\n"
        '    return jwt.decode(token, options={"verify_signature": False})\n'
        "def bad_none(token):\n"
        '    return jwt.decode(token, "", algorithms=["none"])\n',
        encoding="utf-8",
    )
    res = scan_repository(tmp_path)
    tags = {tag for f in res.facts for tag in f.control_tags}
    assert "insecure_jwt_verification" in tags
    assert "auth_jwt_oauth" not in tags


def test_parameterized_subprocess_list_not_flagged_as_rce_but_dynamic_or_shell_is(tmp_path: Path) -> None:
    (tmp_path / "safe_git.py").write_text(
        "import subprocess\n"
        "def rev():\n"
        '    return subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True)\n',
        encoding="utf-8",
    )
    res = scan_repository(tmp_path)
    tags = {tag for f in res.facts for tag in f.control_tags}
    assert "subprocess_parameterized" in tags
    assert "dangerous_execution" not in tags
    assert "no_dangerous_exec_detected" in tags


def test_skipped_large_files_recorded_in_stats(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "huge.json").write_bytes(b"a" * (2 * 1024 * 1024 + 10))
    res = scan_repository(tmp_path)
    assert res.stats["skipped_large_files_count"] == 1
    assert "huge.json" in res.stats["skipped_large_files"]
