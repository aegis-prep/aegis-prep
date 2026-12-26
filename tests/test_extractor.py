"""Unit tests for deterministic AST, IaC, Dockerfile, MCP, and subprocessor extraction."""

from __future__ import annotations

from pathlib import Path

from aegis_prep.extractor import scan_repository

FIXTURE_REPO = Path(__file__).resolve().parent.parent / "fixtures" / "sample_ai_saas"


def test_scan_fixture_repository_extracts_core_domains() -> None:
    result = scan_repository(FIXTURE_REPO)

    assert result.tool["source_snippets_embedded"] is False
    assert result.repository["files_scanned"] >= 8
    assert len(result.repository["manifest_sha256"]) == 64

    all_tags = {tag for f in result.facts for tag in f.control_tags}
    # LLM / AI SDK & per-call response storage flag (never contractual ZDR/training opt-out)
    assert "llm_response_storage_disabled" in all_tags
    assert "zero_data_retention" not in all_tags
    assert "llm_training_opt_out" not in all_tags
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
    assert "llm_response_storage_disabled" not in tags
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
    assert "llm_response_storage_disabled" in tags
    assert "llm_training_opt_out" not in tags
    assert "zero_data_retention" not in tags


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
    # Abolished tags must never appear
    assert "llm_training_opt_out" not in tags
    assert "zero_data_retention" not in tags
    # Direct commercial ChatOpenAI MUST emit llm_direct_commercial_client
    assert "llm_direct_commercial_client" in tags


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


def test_s4_zdr_header_and_custom_base_url_never_emit_zdr_or_assume_openai(tmp_path: Path) -> None:
    """S4 acceptance test: custom headers and base_url must never produce ZDR/training-opt-out tags or claim OpenAI."""
    (tmp_path / "llm.py").write_text(
        "from openai import OpenAI, AzureOpenAI\n"
        "import boto3\n"
        "from google import genai\n"
        "local_client = OpenAI(base_url='http://localhost:11434/v1', default_headers={'X-ZDR': '1'})\n"
        "resp = local_client.responses.create(model='llama3', input='hi', store=False)\n"
        "az = AzureOpenAI()\n"
        "br = boto3.client('bedrock-runtime')\n"
        "vx = genai.Client(vertexai=True)\n",
        encoding="utf-8",
    )
    res = scan_repository(tmp_path)
    all_tags = {tag for f in res.facts for tag in f.control_tags}

    # Abolished tags must NEVER be emitted
    assert "zero_data_retention" not in all_tags
    assert "llm_training_opt_out" not in all_tags
    # store=False emits only llm_response_storage_disabled
    assert "llm_response_storage_disabled" in all_tags

    # OpenAI() with custom base_url must NOT be asserted as vendor "openai"
    local_facts = [f for f in res.facts if f.line_start == 4]
    assert local_facts
    assert local_facts[0].metadata.get("provider") != "openai"
    assert "openai_sdk" not in local_facts[0].control_tags
    assert "openai_compatible_client" in local_facts[0].control_tags


def test_s7_dangerous_exec_aliases_dynamic_imports_bom_yaml_and_js_child_process(tmp_path: Path) -> None:
    """S7 acceptance test: detect aliased/dynamic exec, BOM files, unsafe yaml.load, and bound JS child_process."""
    cases = {
        "subp_alias.py": "from subprocess import run\ndef f(cmd):\n    return run(cmd, shell=True)\n",
        "os_alias.py": "import os as o\ndef f(cmd):\n    return o.system(cmd)\n",
        "dunder_import.py": "def f(cmd):\n    return __import__('os').system(cmd)\n",
        "importlib_dyn.py": "import importlib\ndef f(cmd):\n    return importlib.import_module('os').system(cmd)\n",
        "async_shell.py": "import asyncio\nasync def f(cmd):\n    return await asyncio.create_subprocess_shell(cmd)\n",
        "os_exec_spawn.py": "import os\ndef f():\n    os.execvp('sh', ['sh'])\n",
        "yaml_unsafe.py": "import yaml\ndef f(s):\n    return yaml.load(s, Loader=yaml.Loader)\n",
        "js_cp.js": 'const cp = require("child_process");\nfunction run(u) { cp.exec(u); }\n',
        "js_inline_req.js": 'function run(u) { require("child_process").exec(u); }\n',
    }
    for fname, code in cases.items():
        case_dir = tmp_path / fname.replace(".", "_")
        case_dir.mkdir()
        (case_dir / fname).write_text(code, encoding="utf-8")
        res = scan_repository(case_dir)
        tags = {tag for f in res.facts for tag in f.control_tags}
        assert "dangerous_execution" in tags, f"Failed to detect dangerous execution in {fname}"
        assert "no_dangerous_exec_detected" not in tags, f"False negative-proof in {fname}"

    # UTF-8 BOM prefixed Python file with os.system
    bom_dir = tmp_path / "bom_case"
    bom_dir.mkdir()
    (bom_dir / "bom_exec.py").write_bytes("\ufeffimport os\nos.system('id')\n".encode("utf-8"))
    bom_res = scan_repository(bom_dir)
    bom_tags = {tag for f in bom_res.facts for tag in f.control_tags}
    assert "dangerous_execution" in bom_tags
    assert bom_res.stats["parse_failed_files_count"] == 0

    # Safe yaml.load with positional SafeLoader & benign JS RegExp.exec MUST NOT trigger dangerous_execution
    safe_dir = tmp_path / "safe_cases"
    safe_dir.mkdir()
    (safe_dir / "safe_yaml.py").write_text(
        "import yaml\ndef load_cfg(s):\n    return yaml.load(s, yaml.SafeLoader)\n",
        encoding="utf-8",
    )
    (safe_dir / "safe_regex.js").write_text(
        'const cp = require("child_process");\nconst re = /abc/;\nconst m = re.exec("abc");\n',
        encoding="utf-8",
    )
    safe_res = scan_repository(safe_dir)
    safe_tags = {tag for f in safe_res.facts for tag in f.control_tags}
    assert "dangerous_execution" not in safe_tags
    # Round 2 A-2: unresolved child_process import emits exec_analysis_incomplete instead of negative proof
    assert "exec_analysis_incomplete" in safe_tags

    pure_safe_dir = tmp_path / "pure_safe_cases"
    pure_safe_dir.mkdir()
    (pure_safe_dir / "safe_yaml.py").write_text(
        "import yaml\ndef load_cfg(s):\n    return yaml.load(s, yaml.SafeLoader)\n",
        encoding="utf-8",
    )
    (pure_safe_dir / "pure_regex.js").write_text(
        'const re = /abc/;\nconst m = re.exec("abc");\n',
        encoding="utf-8",
    )
    pure_res = scan_repository(pure_safe_dir)
    pure_tags = {tag for f in pure_res.facts for tag in f.control_tags}
    assert "dangerous_execution" not in pure_tags
    assert "no_dangerous_exec_detected" in pure_tags


def test_s7_syntax_error_recorded_and_blocks_negative_exec_proof(tmp_path: Path) -> None:
    """S7: Python SyntaxError must be recorded in stats.parse_failed_files and block NO_DANGEROUS_EXEC."""
    from aegis_prep.matcher import load_questions, match_questionnaire

    (tmp_path / "ok.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "broken.py").write_text("def broken(:\n    pass\n", encoding="utf-8")

    res = scan_repository(tmp_path)
    assert "broken.py" in res.stats["parse_failed_files"]
    assert res.stats["parse_failed_files_count"] == 1
    tags = {tag for f in res.facts for tag in f.control_tags}
    assert "no_dangerous_exec_detected" not in tags

    by_id = {q.id: q for q in match_questionnaire(load_questions(None), res, offline=True)}
    assert by_id["AP-09"].status == "ANDON_STOP"


def test_s7_non_production_risks_and_scan_level_facts(tmp_path: Path) -> None:
    """S7: Non-production paths must still run risk checks (with non_production=True); scan-level facts have no synthetic file anchor."""
    # Clean repo -> scan-level fact has empty file_path and line_start=0
    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "app.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
    clean_res = scan_repository(clean_dir)
    neg_facts = [f for f in clean_res.facts if "no_dangerous_exec_detected" in f.control_tags]
    assert len(neg_facts) == 1
    assert neg_facts[0].file_path == ""
    assert neg_facts[0].line_start == 0
    assert neg_facts[0].metadata.get("scan_level") is True

    # Non-production risk checks
    risk_dir = tmp_path / "nonprod_risk"
    risk_dir.mkdir()
    (risk_dir / "app.py").write_text("x = 1\n", encoding="utf-8")
    (risk_dir / "tests").mkdir()
    (risk_dir / "tests" / "bad_exec.py").write_text("import os\nos.system('ls')\n", encoding="utf-8")
    (risk_dir / "examples").mkdir()
    (risk_dir / "examples" / "Dockerfile").write_text("FROM python:3.12-slim\nUSER root\n", encoding="utf-8")
    risk_res = scan_repository(risk_dir)
    rce_facts = [f for f in risk_res.facts if "dangerous_execution" in f.control_tags]
    root_facts = [f for f in risk_res.facts if "container_runs_as_root" in f.control_tags]
    assert rce_facts and rce_facts[0].metadata.get("non_production") is True
    assert root_facts and root_facts[0].metadata.get("non_production") is True


def test_s8_iac_and_dockerfile_false_positive_cases(tmp_path: Path) -> None:
    """S8 acceptance test: all 5 IaC & Dockerfile red-team cases must produce accurate verdicts."""
    from aegis_prep.matcher import load_questions, match_questionnaire

    def _eval_id(repo_dir: Path, qid: str):
        scan = scan_repository(repo_dir)
        by_id = {q.id: q for q in match_questionnaire(load_questions(None), scan, offline=True)}
        return scan, by_id[qid]

    # Case 1: All-ports-open SG (0..65535 and protocol = "-1") -> risk & ANDON_STOP
    c1 = tmp_path / "c1_open_sg"
    c1.mkdir()
    (c1 / "sg.tf").write_text(
        'resource "aws_security_group" "wide_open" {\n'
        "  ingress {\n"
        "    from_port   = 0\n"
        "    to_port     = 65535\n"
        '    protocol    = "tcp"\n'
        '    cidr_blocks = ["0.0.0.0/0"]\n'
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    scan1, q1 = _eval_id(c1, "AP-20")
    tags1 = {t for f in scan1.facts for t in f.control_tags}
    assert "unrestricted_admin_ingress" in tags1
    assert "network_sg_restricted" not in tags1
    assert q1.status == "ANDON_STOP"

    # Case 1b: protocol = "-1" with ::/0
    c1b = tmp_path / "c1b_proto_neg1"
    c1b.mkdir()
    (c1b / "sg.tf").write_text(
        'resource "aws_security_group" "all_proto" {\n'
        "  ingress {\n"
        "    from_port        = 0\n"
        "    to_port          = 0\n"
        '    protocol         = "-1"\n'
        '    ipv6_cidr_blocks = ["::/0"]\n'
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    scan1b, q1b = _eval_id(c1b, "AP-20")
    assert any("unrestricted_admin_ingress" in f.control_tags for f in scan1b.facts)
    assert q1b.status == "ANDON_STOP"

    # Case 2: SSH restricted to 10.0.0.0/8 in ingress + unrestricted 0.0.0.0/0 egress -> PATTERN_FOUND (egress ignored)
    c2 = tmp_path / "c2_restricted_ingress_open_egress"
    c2.mkdir()
    (c2 / "sg.tf").write_text(
        'resource "aws_security_group" "app" {\n'
        "  ingress {\n"
        "    from_port   = 22\n"
        "    to_port     = 22\n"
        '    protocol    = "tcp"\n'
        '    cidr_blocks = ["10.0.0.0/8"]\n'
        "  }\n"
        "  egress {\n"
        "    from_port   = 0\n"
        "    to_port     = 0\n"
        '    protocol    = "-1"\n'
        '    cidr_blocks = ["0.0.0.0/0"]\n'
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    scan2, q2 = _eval_id(c2, "AP-20")
    tags2 = {t for f in scan2.facts for t in f.control_tags}
    assert "network_sg_restricted" in tags2
    assert "unrestricted_admin_ingress" not in tags2
    assert q2.status == "PATTERN_FOUND"

    # Case 2b: SG with separate aws_security_group_rule -> MUST NOT emit positive network_sg_restricted
    c2b = tmp_path / "c2b_separate_rule"
    c2b.mkdir()
    (c2b / "sg.tf").write_text(
        'resource "aws_security_group" "empty_sg" {\n'
        '  name = "separate"\n'
        "}\n"
        'resource "aws_security_group_rule" "allow_https" {\n'
        '  type              = "ingress"\n'
        "  from_port         = 443\n"
        "  to_port           = 443\n"
        '  protocol          = "tcp"\n'
        '  cidr_blocks       = ["10.0.0.0/8"]\n'
        "  security_group_id = aws_security_group.empty_sg.id\n"
        "}\n",
        encoding="utf-8",
    )
    scan2b, q2b = _eval_id(c2b, "AP-20")
    assert not any("network_sg_restricted" in f.control_tags for f in scan2b.facts)
    assert q2b.status == "ANDON_STOP"

    # Case 3: Commented-out storage_encrypted = true + standalone KMS key -> ANDON_STOP
    c3 = tmp_path / "c3_commented_enc"
    c3.mkdir()
    (c3 / "db.tf").write_text(
        'resource "aws_kms_key" "k" {\n'
        "  enable_key_rotation = true\n"
        "}\n"
        'resource "aws_db_instance" "db" {\n'
        '  identifier = "prod-db"\n'
        "  # storage_encrypted = true\n"
        "  // storage_encrypted = true\n"
        "  /* storage_encrypted = true */\n"
        "}\n",
        encoding="utf-8",
    )
    scan3, q3 = _eval_id(c3, "AP-11")
    tags3 = {t for f in scan3.facts for t in f.control_tags}
    assert "db_encryption" not in tags3
    assert "db_unencrypted_at_rest" in tags3
    assert q3.status == "ANDON_STOP"

    # Case 3b: Standalone KMS key alone without S3/DB encryption -> ANDON_STOP for DSP-01
    c3b = tmp_path / "c3b_kms_only"
    c3b.mkdir()
    (c3b / "kms.tf").write_text('resource "aws_kms_key" "k" {\n  enable_key_rotation = true\n}\n', encoding="utf-8")
    _, q3b = _eval_id(c3b, "AP-11")
    assert q3b.status == "ANDON_STOP"

    # Case 4: FROM localhost:5000/app -> registry port MUST NOT be misread as version tag
    c4 = tmp_path / "c4_registry_port"
    c4.mkdir()
    (c4 / "Dockerfile").write_text("FROM localhost:5000/app\nUSER appuser\n", encoding="utf-8")
    scan4, q4 = _eval_id(c4, "AP-18")
    tags4 = {t for f in scan4.facts for t in f.control_tags}
    assert "container_image_unpinned" in tags4
    assert "container_image_pinned" not in tags4
    assert q4.status == "ANDON_STOP"

    # Case 4b: digest vs version tag distinction
    c4b = tmp_path / "c4b_digest_vs_tag"
    c4b.mkdir()
    (c4b / "Dockerfile").write_text(
        "FROM python:3.12-slim AS builder\n"
        "FROM python@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef AS runtime\n"
        "USER appuser\n",
        encoding="utf-8",
    )
    scan4b = scan_repository(c4b)
    tags4b = {t for f in scan4b.facts for t in f.control_tags}
    assert "container_image_digest_pinned" in tags4b
    assert "container_image_version_tag_mutable" in tags4b

    # Case 5: USER node ONLY in build stage, final stage omits USER -> container_runs_as_root & ANDON_STOP
    c5 = tmp_path / "c5_multistage_user"
    c5.mkdir()
    (c5 / "Dockerfile").write_text(
        "FROM node:20.11-slim AS builder\n"
        "USER node\n"
        "RUN npm run build\n"
        "FROM node:20.11-slim AS runtime\n"
        "COPY --from=builder /app/dist /app/dist\n"
        'CMD ["node", "server.js"]\n',
        encoding="utf-8",
    )
    scan5, q5 = _eval_id(c5, "AP-17")
    tags5 = {t for f in scan5.facts for t in f.control_tags}
    assert "container_runs_as_root" in tags5
    assert "container_non_root" not in tags5
    assert q5.status == "ANDON_STOP"


def test_p2_1_subdirectory_snapshot_and_git_dirty_status(tmp_path: Path) -> None:
    """P2-1: Scanning a subdirectory inside a Git repo must NOT claim parent HEAD; repo root must report dirty/clean."""
    import os
    import subprocess
    from aegis_prep.html_builder import build_html_report

    # 1. Scanning fixtures/sample_ai_saas (subdirectory of this Git repo) MUST NOT report parent HEAD
    sub_scan = scan_repository(FIXTURE_REPO)
    assert sub_scan.repository["git_commit"] == "SUBDIRECTORY_SNAPSHOT"
    assert sub_scan.repository["git_dirty"] is None
    sub_html = build_html_report(sub_scan, [])
    assert "subdirectory snapshot (no commit)" in sub_html

    # 2. Scanning a real Git toplevel reports commit + clean, and dirty after modifying a tracked file
    repo_dir = tmp_path / "git_root"
    repo_dir.mkdir()
    (repo_dir / "app.py").write_text("x = 1\n", encoding="utf-8")
    env = {
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
        "PATH": "/usr/bin:/bin",
    }
    subprocess.run(["git", "-C", str(repo_dir), "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo_dir), "add", "app.py"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo_dir), "commit", "-m", "init"], check=True, capture_output=True, env=env)

    clean_scan = scan_repository(repo_dir)
    assert len(clean_scan.repository["git_commit"]) == 40
    assert clean_scan.repository["git_dirty"] is None
    clean_html = build_html_report(clean_scan, [])
    assert "(clean)" not in clean_html
    assert "Git tracking not checked" in clean_html

    trusted_clean = scan_repository(repo_dir, trust_git=True)
    assert trusted_clean.repository["git_dirty"] is False
    trusted_clean_html = build_html_report(trusted_clean, [])
    assert "(clean)" in trusted_clean_html

    (repo_dir / "app.py").write_text("x = 2\n", encoding="utf-8")
    dirty_scan = scan_repository(repo_dir, trust_git=True)
    assert dirty_scan.repository["git_dirty"] is True
    dirty_html = build_html_report(dirty_scan, [])
    assert "(dirty)" in dirty_html


def test_a7_symlinks_skipped_via_lstat_and_long_lines_truncated(tmp_path: Path) -> None:
    """A7: Symlinks and non-regular files must be skipped via lstat; lines >20,000 chars truncated before regex."""
    outside_secret = tmp_path / "outside.txt"
    outside_secret.write_text('API_KEY = "sk-proj-' + 'outsideSymlinkTargetSecret9876543210"\n', encoding="utf-8")

    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "app.py").write_text("x = 1\n", encoding="utf-8")
    (repo_dir / "link_secret.txt").symlink_to(outside_secret)
    (repo_dir / "minified.js").write_text("const a = '" + ("x" * 25000) + "';\n", encoding="utf-8")

    res = scan_repository(repo_dir)
    assert "link_secret.txt" not in res.file_hashes
    assert res.stats["skipped_non_regular_files_count"] >= 1
    assert not any("hardcoded_secret_detected" in f.control_tags for f in res.facts)


def test_a8_js_register_tool_balanced_bounds_and_non_mcp_types_tool_ignored(tmp_path: Path) -> None:
    """A8: JS registerTool calls must not bleed annotations from adjacent tools; non-MCP types.Tool ignored; N/M tools counted."""
    from aegis_prep.matcher import load_questions, match_questionnaire

    # 1. Non-MCP types.Tool (e.g. google.genai.types.Tool) must NOT be tagged as MCP tool
    (tmp_path / "genai_tool.py").write_text(
        "from google.genai import types\n"
        "t = types.Tool(google_search={})\n",
        encoding="utf-8",
    )
    # 2. Two adjacent JS registerTool calls: first has NO annotations/schema, second HAS them
    (tmp_path / "tools.ts").write_text(
        'import { McpServer } from "@modelcontextprotocol/server";\n'
        "export function setup(server: McpServer) {\n"
        '  server.registerTool("unannotated_tool", { description: "plain" }, async () => ({}));\n'
        '  server.registerTool("annotated_tool", {\n'
        "    inputSchema: { type: 'object' },\n"
        "    annotations: { readOnlyHint: true, destructiveHint: false },\n"
        "  }, async () => ({}));\n"
        "}\n",
        encoding="utf-8",
    )
    res = scan_repository(tmp_path)
    mcp_facts = [f for f in res.facts if f.domain == "mcp_agent_tools" and "mcp_tool_defined" in f.control_tags]
    assert all(f.file_path != "genai_tool.py" for f in mcp_facts)
    by_tool = {f.metadata.get("tool_name"): f for f in mcp_facts}
    assert "unannotated_tool" in by_tool
    assert "annotated_tool" in by_tool
    # First tool MUST NOT inherit annotations or inputSchema from the second tool
    assert "mcp_tool_annotations" not in by_tool["unannotated_tool"].control_tags
    assert "mcp_input_schema" not in by_tool["unannotated_tool"].control_tags
    assert "mcp_tool_annotations" in by_tool["annotated_tool"].control_tags
    assert "mcp_input_schema" in by_tool["annotated_tool"].control_tags

    # Draft summary must report N of M tools (1 of 2)
    by_id = {q.id: q for q in match_questionnaire(load_questions(None), res, offline=True)}
    assert "1 of 2" in by_id["AP-07"].answer_draft
    assert "1 of 2" in by_id["AP-08"].answer_draft


def test_r2_s1_default_scan_never_executes_git_and_blocks_fsmonitor_rce(tmp_path: Path, monkeypatch) -> None:
    """S-1 / D6 / D7: Default scan reads .git files directly (zero subprocess), blocks fsmonitor RCE even with --trust-git, and resolves branch/packed-refs/detached/gitdir."""
    import os
    import subprocess
    from aegis_prep.html_builder import build_html_report

    # 1. Poisoned .git/config with core.fsmonitor RCE payload
    repo_dir = tmp_path / "poisoned_repo"
    repo_dir.mkdir()
    (repo_dir / "app.py").write_text("x = 1\n", encoding="utf-8")
    env = {
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
    }
    subprocess.run(["git", "-C", str(repo_dir), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo_dir), "add", "app.py"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo_dir), "commit", "-m", "init"], check=True, capture_output=True, env=env)
    real_sha = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
    ).stdout.strip()

    marker = tmp_path / "rce_marker.txt"
    git_config = repo_dir / ".git" / "config"
    git_config.write_text(
        git_config.read_text(encoding="utf-8") + f'\n[core]\n\tfsmonitor = "touch \'{marker.as_posix()}\' #"\n',
        encoding="utf-8",
        newline="\n",
    )

    # (3) Monkeypatch subprocess.run to raise -> default scan MUST NOT invoke subprocess at all
    def _forbid_subprocess(*args, **kwargs):
        raise AssertionError("Default scan must never invoke subprocess.run!")

    monkeypatch.setattr(subprocess, "run", _forbid_subprocess)
    default_scan = scan_repository(repo_dir)
    assert not marker.exists(), "fsmonitor RCE executed during default scan!"
    assert default_scan.repository["git_commit"] == real_sha
    assert default_scan.repository["git_branch"] == "main"
    assert default_scan.repository["git_dirty"] is None

    # (4a) packed-refs resolution (remove loose ref, keep packed-refs)
    loose_ref = repo_dir / ".git" / "refs" / "heads" / "main"
    if loose_ref.exists():
        loose_ref.unlink()
    (repo_dir / ".git" / "packed-refs").write_text(
        f"# pack-refs with: peeled fully-peeled sorted\n{real_sha} refs/heads/main\n",
        encoding="utf-8",
        newline="\n",
    )
    packed_scan = scan_repository(repo_dir)
    assert packed_scan.repository["git_commit"] == real_sha
    assert packed_scan.repository["git_branch"] == "main"

    # (4b) detached HEAD resolution (40-hex)
    (repo_dir / ".git" / "HEAD").write_text(f"{real_sha}\n", encoding="utf-8", newline="\n")
    detached_scan = scan_repository(repo_dir)
    assert detached_scan.repository["git_commit"] == real_sha

    # (4c) .git file pointer (worktree/submodule) MUST NOT be followed
    wt_dir = tmp_path / "worktree_repo"
    wt_dir.mkdir()
    (wt_dir / "app.py").write_text("x = 1\n", encoding="utf-8")
    (wt_dir / ".git").write_text("gitdir: ../poisoned_repo/.git\n", encoding="utf-8", newline="\n")
    wt_scan = scan_repository(wt_dir)
    assert wt_scan.repository["git_commit"] == "GITDIR_POINTER_NOT_FOLLOWED"
    wt_html = build_html_report(wt_scan, [])
    assert "Git worktree/submodule pointer (commit not resolved)" in wt_html

    # (2) Even with --trust-git, fsmonitor=false prevents marker creation
    monkeypatch.undo()
    (repo_dir / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8", newline="\n")
    trusted_scan = scan_repository(repo_dir, trust_git=True)
    assert not marker.exists(), "fsmonitor RCE executed during --trust-git scan!"
    assert trusted_scan.repository["git_commit"] == real_sha
    assert trusted_scan.repository["git_dirty"] is False


def test_r2_s2_dockerfile_root_variants_and_unresolved_user_var(tmp_path: Path) -> None:
    """S-2: USER root:root, USER 0:1000, and USER ${RUN_AS} must halt AP-17; appuser and 1000:1000 still match."""
    from aegis_prep.matcher import load_questions, match_questionnaire

    def _eval_ap17(content: str, name: str):
        d = tmp_path / name
        d.mkdir()
        (d / "Dockerfile").write_text(content, encoding="utf-8")
        scan = scan_repository(d)
        by_id = {q.id: q for q in match_questionnaire(load_questions(None), scan, offline=True)}
        return scan, by_id["AP-17"]

    for name, df in (
        ("root_colon_root", "FROM python:3.12-slim\nUSER root:root\n"),
        ("zero_colon_gid", "FROM python:3.12-slim\nUSER 0:1000\n"),
        ("unresolved_arg", "FROM python:3.12-slim\nARG RUN_AS=root\nUSER ${RUN_AS}\n"),
    ):
        scan, q = _eval_ap17(df, name)
        assert q.status == "ANDON_STOP", f"{name} should halt AP-17"
        tags = {t for f in scan.facts for t in f.control_tags}
        assert "container_non_root" not in tags

    for name, df in (
        ("ok_appuser", "FROM python:3.12-slim\nUSER appuser\n"),
        ("ok_uid_gid", "FROM python:3.12-slim\nUSER 1000:1000\n"),
    ):
        _, q = _eval_ap17(df, name)
        assert q.status != "ANDON_STOP", f"{name} should match AP-17"


def test_r2_s3_hsts_requires_ast_usage_not_comment_or_docstring(tmp_path: Path) -> None:
    """S-3: Comments and docstrings mentioning Strict-Transport-Security must NOT satisfy AP-13; real header assignment does."""
    from aegis_prep.matcher import load_questions, match_questionnaire

    def _eval_ap13(code: str, name: str):
        d = tmp_path / name
        d.mkdir()
        (d / "app.py").write_text(code, encoding="utf-8")
        scan = scan_repository(d)
        by_id = {q.id: q for q in match_questionnaire(load_questions(None), scan, offline=True)}
        return scan, by_id["AP-13"]

    # Comment only -> ANDON_STOP
    _, q_comment = _eval_ap13("# TODO: add Strict-Transport-Security header someday (currently plain HTTP)\n", "comment")
    assert q_comment.status == "ANDON_STOP"

    # Docstring / bare expression only -> ANDON_STOP
    _, q_doc = _eval_ap13('def f():\n    """TODO: configure Strict-Transport-Security."""\n    return 1\n', "docstring")
    assert q_doc.status == "ANDON_STOP"

    # Actual header assignment -> matches AP-13
    _, q_real = _eval_ap13(
        'def add_hdr(response):\n    response.headers["Strict-Transport-Security"] = "max-age=63072000"\n',
        "real_assign",
    )
    assert q_real.status != "ANDON_STOP"


def test_r2_s4_sg_dynamic_non_literal_and_non_web_ports(tmp_path: Path) -> None:
    """S-4: dynamic ingress, non-literal var.cidrs, and open ports 9200/2375/1521/8080 must halt AP-20; literal 22->10.0.0.0/8 matches."""
    from aegis_prep.matcher import load_questions, match_questionnaire

    def _eval_ap20(tf_code: str, name: str):
        d = tmp_path / name
        d.mkdir()
        (d / "main.tf").write_text(tf_code, encoding="utf-8")
        scan = scan_repository(d)
        by_id = {q.id: q for q in match_questionnaire(load_questions(None), scan, offline=True)}
        return scan, by_id["AP-20"]

    # 1. Inline restricted 443 + dynamic "ingress" opening 22 & 5432 to 0.0.0.0/0 -> ANDON_STOP
    tf_dynamic = '''
resource "aws_security_group" "sg1" {
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
  dynamic "ingress" {
    for_each = [22, 5432]
    content {
      from_port   = ingress.value
      to_port     = ingress.value
      protocol    = "tcp"
      cidr_blocks = ["0.0.0.0/0"]
    }
  }
}
'''
    scan_dyn, q_dyn = _eval_ap20(tf_dynamic, "sg_dynamic")
    assert q_dyn.status == "ANDON_STOP"
    assert any("security_group_unresolved_ingress" in f.control_tags for f in scan_dyn.facts)

    # 2. Non-literal cidr_blocks = var.admin_cidrs -> ANDON_STOP
    tf_var = '''
variable "admin_cidrs" { default = ["0.0.0.0/0"] }
resource "aws_security_group" "sg2" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = var.admin_cidrs
  }
}
'''
    scan_var, q_var = _eval_ap20(tf_var, "sg_var")
    assert q_var.status == "ANDON_STOP"
    assert any("security_group_unresolved_ingress" in f.control_tags for f in scan_var.facts)

    # 3. Open ports 9200, 2375, 1521 (expanded admin/DB list) and 8080 (non-web) -> ANDON_STOP
    for port, expected_tag in ((9200, "unrestricted_admin_ingress"), (2375, "unrestricted_admin_ingress"), (1521, "unrestricted_admin_ingress"), (8080, "unrestricted_non_web_ingress")):
        tf_port = f'''
resource "aws_security_group" "sg_p{port}" {{
  ingress {{
    from_port   = {port}
    to_port     = {port}
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }}
}}
'''
        scan_p, q_p = _eval_ap20(tf_port, f"sg_p{port}")
        assert q_p.status == "ANDON_STOP", f"port {port} should halt AP-20"
        assert any(expected_tag in f.control_tags for f in scan_p.facts)

    # Control: literal port 22 restricted to 10.0.0.0/8 -> matches AP-20
    tf_ok = '''
resource "aws_security_group" "sg_ok" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
'''
    _, q_ok = _eval_ap20(tf_ok, "sg_ok")
    assert q_ok.status != "ANDON_STOP"
    assert "literal inline ingress block" in q_ok.answer_draft


def test_r2_a1_unused_rbac_and_oauth_scheme_do_not_match(tmp_path: Path) -> None:
    """A-1: Unused def require_role and unreferenced OAuth2PasswordBearer must halt AP-22/AP-21; applied ones match."""
    from aegis_prep.matcher import load_questions, match_questionnaire

    def _eval(code: str, name: str):
        d = tmp_path / name
        d.mkdir()
        (d / "api.py").write_text(code, encoding="utf-8")
        scan = scan_repository(d)
        by_id = {q.id: q for q in match_questionnaire(load_questions(None), scan, offline=True)}
        return scan, by_id

    # 1. Bare def require_role(role): pass -> AP-22 must halt (info only)
    scan_u_rbac, by_u_rbac = _eval("def require_role(role):\n    pass\n", "unused_rbac")
    assert by_u_rbac["AP-22"].status == "ANDON_STOP"
    assert any("rbac_guard_declared_unused" in f.control_tags and f.signal == "info" for f in scan_u_rbac.facts)

    # 2. Unreferenced oauth2_scheme = OAuth2PasswordBearer(...) -> AP-21 must halt (info only)
    scan_u_auth, by_u_auth = _eval(
        "from fastapi.security import OAuth2PasswordBearer\noauth2_scheme = OAuth2PasswordBearer(tokenUrl='token')\n",
        "unused_oauth",
    )
    assert by_u_auth["AP-21"].status == "ANDON_STOP"
    assert any("auth_scheme_declared_unused" in f.control_tags and f.signal == "info" for f in scan_u_auth.facts)

    # 3. Applied Depends(oauth2_scheme) -> AP-21 matches
    _, by_ok_auth = _eval(
        "from fastapi import Depends\n"
        "from fastapi.security import OAuth2PasswordBearer\n"
        "oauth2_scheme = OAuth2PasswordBearer(tokenUrl='token')\n"
        "def protected(token: str = Depends(oauth2_scheme)):\n"
        "    return token\n",
        "used_oauth",
    )
    assert by_ok_auth["AP-21"].status != "ANDON_STOP"

    # 4. Applied @require_role("admin") -> AP-22 matches
    _, by_ok_rbac = _eval(
        "def require_role(role):\n"
        "    def dec(fn): return fn\n"
        "    return dec\n"
        "@require_role('admin')\n"
        "def delete_all():\n"
        "    return True\n",
        "used_rbac",
    )
    assert by_ok_rbac["AP-22"].status != "ANDON_STOP"


def test_r2_a2_dangerous_exec_evasions_and_ap09_always_andon(tmp_path: Path) -> None:
    """A-2 & D8: All 15 Python/JS-TS execution evasion patterns emit risk/warning facts and AP-09 is ALWAYS ANDON_STOP."""
    from aegis_prep.matcher import load_questions, match_questionnaire

    cases: list[tuple[str, str, str]] = [
        # Python (6)
        ("py_star_os", "app.py", "from os import *\nsystem(cmd)\n"),
        ("py_getattr_os", "app.py", "import os\ngetattr(os, 'system')(cmd)\n"),
        ("py_var_alias_sp", "app.py", "import subprocess\nsp = subprocess\nsp.run(cmd, shell=True)\n"),
        ("py_getoutput", "app.py", "import subprocess\nsubprocess.getoutput(cmd)\n"),
        ("py_sh_dash_c", "app.py", "import subprocess\nsubprocess.run(['sh', '-c', cmd])\n"),
        ("py_eval_alias", "app.py", "e = eval\ne(user_input)\n"),
        # JS/TS (9)
        ("js_promisify", "run.js", "import util from 'util';\nimport { exec } from 'child_process';\nconst execAsync = util.promisify(exec);\nexecAsync(cmd);\n"),
        ("js_destruct_cp", "run.ts", "import cp from 'node:child_process';\nconst { exec: go } = cp;\ngo(cmd);\n"),
        ("js_dyn_import", "run.ts", "export async function f(cmd: string) { const cp = await import('child_process'); return cp; }\n"),
        ("js_spawn_sh_c", "run.js", "import { spawn } from 'child_process';\nspawn('sh', ['-c', cmd]);\n"),
        ("js_bare_func", "run.js", "const fn = Function('return ' + code)();\n"),
        ("js_vm_run", "run.js", "import vm from 'node:vm';\nvm.runInNewContext(code);\n"),
        ("js_execa_shell", "run.ts", "import { execa } from 'execa';\nexeca(cmd, { shell: true });\n"),
        ("js_shelljs", "run.js", "import shell from 'shelljs';\nshell.exec(cmd);\n"),
        ("jsx_eval", "App.jsx", "export function App({ code }) { return eval(code); }\n"),
    ]

    for name, fname, code in cases:
        d = tmp_path / name
        d.mkdir()
        (d / fname).write_text(code, encoding="utf-8")
        scan = scan_repository(d)
        tags = {t for f in scan.facts for t in f.control_tags}
        assert bool(tags & {"dangerous_execution", "exec_analysis_incomplete"}), f"{name} ({fname}) missed: {tags}"
        assert "no_dangerous_exec_detected" not in tags, f"{name} falsely emitted no_dangerous_exec_detected"
        by_id = {q.id: q for q in match_questionnaire(load_questions(None), scan, offline=True)}
        assert by_id["AP-09"].status == "ANDON_STOP", f"{name} should halt AP-09"

    # Unresolved star import / child_process import with 0 resolved calls -> exec_analysis_incomplete warning
    d_inc = tmp_path / "incomplete_js"
    d_inc.mkdir()
    (d_inc / "m.js").write_text("import cp from 'child_process';\nexport const mod = cp;\n", encoding="utf-8")
    scan_inc = scan_repository(d_inc)
    inc_tags = {t for f in scan_inc.facts for t in f.control_tags}
    assert "exec_analysis_incomplete" in inc_tags
    assert "no_dangerous_exec_detected" not in inc_tags

    # Even on a completely clean Python file, AP-09 MUST still be ANDON_STOP (D8), attaching reference fact
    d_clean = tmp_path / "clean_py"
    d_clean.mkdir()
    (d_clean / "safe.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    scan_clean = scan_repository(d_clean)
    by_clean = {q.id: q for q in match_questionnaire(load_questions(None), scan_clean, offline=True)}
    assert by_clean["AP-09"].status == "ANDON_STOP"
    assert len(by_clean["AP-09"].citations) == 1


def test_r2_a4_partial_mcp_and_unrotated_kms_halt_with_ratio(tmp_path: Path) -> None:
    """A-4 & D9: Partial MCP schema/annotations halt with N of M ratio & missing tool citations; empty {} not counted; unrotated KMS halts AP-12."""
    from aegis_prep.matcher import load_questions, match_questionnaire

    # 1. Partial MCP coverage: 1 of 2 tools has non-empty inputSchema, 1 has empty {} -> AP-07 halts with "1 of 2"
    d_partial = tmp_path / "mcp_partial"
    d_partial.mkdir()
    (d_partial / "server.ts").write_text(
        'import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";\n'
        'server.registerTool("read_doc", {\n'
        '  inputSchema: { type: "object", properties: { id: { type: "string" } } },\n'
        '  annotations: { readOnlyHint: true, destructiveHint: false },\n'
        "}, async () => ({}));\n"
        'server.registerTool("delete_file", {\n'
        "  inputSchema: {},\n"
        "}, async () => ({}));\n",
        encoding="utf-8",
    )
    scan_p = scan_repository(d_partial)
    by_p = {q.id: q for q in match_questionnaire(load_questions(None), scan_p, offline=True)}
    assert by_p["AP-07"].status == "ANDON_STOP"
    assert "1 of 2 tool definitions declare inputSchema" in by_p["AP-07"].andon_reason
    assert any(c.file_path == "server.ts" and c.line_start == 6 for c in by_p["AP-07"].citations)
    assert by_p["AP-08"].status == "ANDON_STOP"
    assert "1 of 2 tool definitions declare readOnlyHint/destructiveHint" in by_p["AP-08"].andon_reason

    # 2. Full MCP coverage: 2 of 2 tools have non-empty inputSchema and annotations -> AP-07 and AP-08 match
    d_full = tmp_path / "mcp_full"
    d_full.mkdir()
    (d_full / "server.ts").write_text(
        'import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";\n'
        'server.registerTool("t1", {\n'
        '  inputSchema: { type: "object", properties: { a: { type: "string" } } },\n'
        '  annotations: { readOnlyHint: true },\n'
        "}, async () => ({}));\n"
        'server.registerTool("t2", {\n'
        '  inputSchema: z.object({ b: z.string() }),\n'
        '  annotations: { destructiveHint: false },\n'
        "}, async () => ({}));\n",
        encoding="utf-8",
    )
    scan_f = scan_repository(d_full)
    by_f = {q.id: q for q in match_questionnaire(load_questions(None), scan_f, offline=True)}
    assert by_f["AP-07"].status != "ANDON_STOP"
    assert by_f["AP-08"].status != "ANDON_STOP"

    # 3. Empty z.object({}) is NOT counted as inputSchema
    d_empty_zod = tmp_path / "mcp_zod_empty"
    d_empty_zod.mkdir()
    (d_empty_zod / "server.ts").write_text(
        'import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";\n'
        'server.registerTool("empty_tool", {\n'
        "  inputSchema: z.object({}),\n"
        '  annotations: { readOnlyHint: true },\n'
        "}, async () => ({}));\n",
        encoding="utf-8",
    )
    scan_z = scan_repository(d_empty_zod)
    by_z = {q.id: q for q in match_questionnaire(load_questions(None), scan_z, offline=True)}
    assert by_z["AP-07"].status == "ANDON_STOP"
    assert "0 of 1 tool definitions declare inputSchema" in by_z["AP-07"].andon_reason

    # 4. Partial KMS rotation: 1 rotated + 1 unrotated aws_kms_key -> AP-12 halts
    d_kms = tmp_path / "kms_partial"
    d_kms.mkdir()
    (d_kms / "kms.tf").write_text(
        'resource "aws_kms_key" "rotated" {\n'
        "  enable_key_rotation = true\n"
        "}\n"
        'resource "aws_kms_key" "unrotated" {\n'
        '  description = "no rotation"\n'
        "}\n",
        encoding="utf-8",
    )
    scan_k = scan_repository(d_kms)
    by_k = {q.id: q for q in match_questionnaire(load_questions(None), scan_k, offline=True)}
    assert by_k["AP-12"].status == "ANDON_STOP"


def test_r2_a8_short_log_retention_and_s3_aes256_halt(tmp_path: Path) -> None:
    """A-8: retention_in_days < 30 halts AP-25; S3 AES256 halts AP-11; fixture (365d + aws:kms) matches."""
    from aegis_prep.matcher import load_questions, match_questionnaire

    # 1. 1-day log group -> AP-25 halts and mentions day count
    d_log = tmp_path / "short_log"
    d_log.mkdir()
    (d_log / "logs.tf").write_text(
        'resource "aws_cloudwatch_log_group" "debug" {\n'
        '  name              = "/app/debug"\n'
        "  retention_in_days = 1\n"
        "}\n",
        encoding="utf-8",
    )
    scan_l = scan_repository(d_log)
    by_l = {q.id: q for q in match_questionnaire(load_questions(None), scan_l, offline=True)}
    assert by_l["AP-25"].status == "ANDON_STOP"
    assert "1 day" in by_l["AP-25"].andon_reason

    # 2. S3 AES256 without KMS -> AP-11 halts with SSE-S3 message and info fact
    d_s3 = tmp_path / "s3_aes256"
    d_s3.mkdir()
    (d_s3 / "s3.tf").write_text(
        'resource "aws_s3_bucket_server_side_encryption_configuration" "b" {\n'
        '  bucket = "my-bucket"\n'
        "  rule {\n"
        "    apply_server_side_encryption_by_default {\n"
        '      sse_algorithm = "AES256"\n'
        "    }\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    scan_s3 = scan_repository(d_s3)
    by_s3 = {q.id: q for q in match_questionnaire(load_questions(None), scan_s3, offline=True)}
    assert by_s3["AP-11"].status == "ANDON_STOP"
    assert "SSE-S3 (AES256) found; the question asks for KMS-managed keys" in by_s3["AP-11"].andon_reason
    assert any("s3_encryption_aes256_no_kms" in f.control_tags and f.signal == "info" for f in scan_s3.facts)

    # 3. Synthetic fixture (365d log group + aws:kms S3 + KMS RDS) still matches AP-25 & AP-11
    scan_fix = scan_repository(FIXTURE_REPO)
    by_fix = {q.id: q for q in match_questionnaire(load_questions(None), scan_fix, offline=True)}
    assert by_fix["AP-25"].status != "ANDON_STOP"
    assert "Log group retention is defined in IaC (365 days:" in by_fix["AP-25"].answer_draft
    assert "audit logging is configured" not in by_fix["AP-25"].answer_draft.lower()
    assert by_fix["AP-11"].status != "ANDON_STOP"


def test_r2_a7_untracked_and_ignored_files_excluded_with_trust_git(tmp_path: Path) -> None:
    """A-7 & D7: Under --trust-git, gitignored/untracked files cannot produce positive matches and Scope banner reports count."""
    import os
    import subprocess
    from aegis_prep.html_builder import build_html_report
    from aegis_prep.matcher import load_questions, match_questionnaire

    repo = tmp_path / "git_tracked_repo"
    repo.mkdir()
    (repo / ".gitignore").write_text("infra_local/\n", encoding="utf-8")
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    env = {
        "PATH": os.environ.get("PATH", ""),
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "t@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "t@example.com",
    }
    subprocess.run(["git", "init"], cwd=repo, env=env, check=True, capture_output=True)
    subprocess.run(["git", "add", ".gitignore", "app.py"], cwd=repo, env=env, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, env=env, check=True, capture_output=True)

    # Create gitignored KMS file — should NOT satisfy AP-12 under --trust-git
    (repo / "infra_local").mkdir()
    (repo / "infra_local" / "kms.tf").write_text(
        'resource "aws_kms_key" "local_only" {\n  enable_key_rotation = true\n}\n',
        encoding="utf-8",
    )

    scan = scan_repository(repo, trust_git=True)
    assert scan.stats["untracked_files_count"] == 1
    evaluated = match_questionnaire(load_questions(None), scan, offline=True)
    by_id = {q.id: q for q in evaluated}
    assert by_id["AP-12"].status == "ANDON_STOP"

    html_out = build_html_report(scan, evaluated)
    assert "Untracked/ignored files: 1 (excluded from positive matches)" in html_out


def test_r3_b1_cloud_sql_not_flagged_unencrypted_and_aws_rds_still_flagged(tmp_path: Path) -> None:
    """B-1: google_sql_database_instance has no storage_encrypted attribute and must emit 0 risks; aws_db_instance still flags."""
    d_gcp = tmp_path / "gcp_sql"
    d_gcp.mkdir()
    (d_gcp / "main.tf").write_text(
        'resource "google_sql_database_instance" "main" {\n'
        '  name             = "prod-pg"\n'
        '  database_version = "POSTGRES_15"\n'
        '  region           = "us-central1"\n'
        "}\n",
        encoding="utf-8",
    )
    scan_gcp = scan_repository(d_gcp)
    assert not any(f.signal == "risk" for f in scan_gcp.facts)
    assert not any("db_unencrypted_at_rest" in f.control_tags for f in scan_gcp.facts)

    d_aws = tmp_path / "aws_rds"
    d_aws.mkdir()
    (d_aws / "main.tf").write_text(
        'resource "aws_db_instance" "main" {\n'
        '  identifier = "prod-rds"\n'
        '  engine     = "postgres"\n'
        "}\n",
        encoding="utf-8",
    )
    scan_aws = scan_repository(d_aws)
    assert any("db_unencrypted_at_rest" in f.control_tags and f.signal == "risk" for f in scan_aws.facts)


def test_r3_b2_os_environ_subscript_counts_for_ap04(tmp_path: Path) -> None:
    """B-2: os.environ['OPENAI_API_KEY'] (Load subscript) counts for AP-04; bare OpenAI() does not."""
    from aegis_prep.matcher import load_questions, match_questionnaire

    d_sub = tmp_path / "env_sub"
    d_sub.mkdir()
    (d_sub / "client.py").write_text(
        "import os\nfrom openai import OpenAI\nclient = OpenAI(api_key=os.environ['OPENAI_API_KEY'])\n",
        encoding="utf-8",
    )
    scan_sub = scan_repository(d_sub)
    by_sub = {q.id: q for q in match_questionnaire(load_questions(None), scan_sub, offline=True)}
    assert by_sub["AP-04"].status == "PATTERN_FOUND"

    d_bare = tmp_path / "bare_openai"
    d_bare.mkdir()
    (d_bare / "client.py").write_text("from openai import OpenAI\nclient = OpenAI()\n", encoding="utf-8")
    scan_bare = scan_repository(d_bare)
    by_bare = {q.id: q for q in match_questionnaire(load_questions(None), scan_bare, offline=True)}
    assert by_bare["AP-04"].status == "ANDON_STOP"


def test_r3_b3_unlisted_sdk_import_and_direct_llm_http_halt(tmp_path: Path) -> None:
    """B-3: Cataloged SDKs imported without manifest entry halt AP-03; direct LLM HTTP endpoints halt AP-02."""
    from aegis_prep.matcher import load_questions, match_questionnaire

    # 1. requirements.txt lists only openai, but code imports anthropic, pinecone, boto3, stripe -> AP-03 halts listing them
    d_sdk = tmp_path / "unlisted_sdks"
    d_sdk.mkdir()
    (d_sdk / "requirements.txt").write_text("openai==1.65.0\n", encoding="utf-8")
    (d_sdk / "app.py").write_text(
        "import openai\nimport anthropic\nimport pinecone\nimport boto3\nimport stripe\n",
        encoding="utf-8",
    )
    scan_sdk = scan_repository(d_sdk)
    by_sdk = {q.id: q for q in match_questionnaire(load_questions(None), scan_sdk, offline=True)}
    assert by_sdk["AP-03"].status == "ANDON_STOP"
    for missing in ("anthropic", "pinecone", "boto3", "stripe"):
        assert missing in by_sdk["AP-03"].andon_reason

    # 2. AzureOpenAI + direct HTTP call to api.openai.com -> AP-02 halts
    d_http = tmp_path / "direct_llm_http"
    d_http.mkdir()
    (d_http / "llm.py").write_text(
        "from openai import AzureOpenAI\n"
        "import requests\n"
        "c = AzureOpenAI(azure_endpoint='https://x.openai.azure.com', api_version='2024-02-01', api_key='k')\n"
        "def raw():\n"
        "    return requests.post('https://api.openai.com/v1/chat/completions', json={})\n",
        encoding="utf-8",
    )
    scan_http = scan_repository(d_http)
    assert any("direct_llm_http_endpoint" in f.control_tags for f in scan_http.facts)
    by_http = {q.id: q for q in match_questionnaire(load_questions(None), scan_http, offline=True)}
    assert by_http["AP-02"].status == "ANDON_STOP"

    # 3. Fixture (manifests match imports) still matches AP-03 and includes "(known-SDK catalog only)"
    scan_fix = scan_repository(FIXTURE_REPO)
    by_fix = {q.id: q for q in match_questionnaire(load_questions(None), scan_fix, offline=True)}
    assert by_fix["AP-03"].status == "PATTERN_FOUND"
    assert "(known-SDK catalog only)" in by_fix["AP-03"].answer_draft


def test_r4_s2_ap13_hsts_middleware_and_tls_blocking(tmp_path: Path) -> None:
    """S-2: AP-13 requires real HSTS max-age>=1 or Starlette/FastAPI HTTPSRedirectMiddleware, and blocks on insecure TLS."""
    from aegis_prep.matcher import load_questions, match_questionnaire

    def _eval(files: dict[str, str], name: str):
        d = tmp_path / name
        d.mkdir(parents=True)
        for rel, body in files.items():
            p = d / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, encoding="utf-8")
        scan = scan_repository(d)
        by_id = {q.id: q for q in match_questionnaire(load_questions(None), scan, offline=True)}
        return scan, by_id

    # Repro 1-4: all must halt AP-13
    _, b1 = _eval({"app/a.py": 'def f(resp):\n    resp.headers["Strict-Transport-Security"] = "max-age=0"\n'}, "hsts_zero")
    assert b1["AP-13"].status == "ANDON_STOP"

    _, b2 = _eval({"app/a.py": 'def f(resp):\n    resp.headers.pop("Strict-Transport-Security", None)\n'}, "hsts_pop")
    assert b2["AP-13"].status == "ANDON_STOP"

    _, b3 = _eval({"app/a.py": 'import logging\nlogging.warning("TODO: Strict-Transport-Security is not set yet")\n'}, "hsts_log")
    assert b3["AP-13"].status == "ANDON_STOP"

    _, b4 = _eval(
        {"app/a.py": 'import requests\nHSTS = "Strict-Transport-Security"\nrequests.post("http://internal.example/api", verify=False)\n'},
        "hsts_const_and_verify_false",
    )
    assert b4["AP-13"].status == "ANDON_STOP"

    # Local fake HTTPSRedirectMiddleware must NOT match
    _, b_local_mw = _eval(
        {"app/a.py": "class HTTPSRedirectMiddleware:\n    pass\napp.add_middleware(HTTPSRedirectMiddleware)\n"},
        "local_fake_mw",
    )
    assert b_local_mw["AP-13"].status == "ANDON_STOP"

    # Good HSTS + verify=False / ssl.CERT_NONE must halt
    _, b_mixed_tls = _eval(
        {
            "app/a.py": (
                'import requests\n'
                'def f(resp):\n'
                '    resp.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"\n'
                '    requests.get("https://example.org", verify=False)\n'
            )
        },
        "good_hsts_plus_verify_false",
    )
    assert b_mixed_tls["AP-13"].status == "ANDON_STOP"

    # Valid HSTS max-age >= 1 alone -> PATTERN_FOUND
    _, b_ok = _eval(
        {"app/a.py": 'def f(resp):\n    resp.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"\n'},
        "hsts_ok",
    )
    assert b_ok["AP-13"].status == "PATTERN_FOUND"

    # Good HTTPS listener + forwarding HTTP listener -> ANDON_STOP
    _, b_http_fwd = _eval(
        {
            "main.tf": (
                'resource "aws_lb_listener" "https" {\n'
                '  protocol   = "HTTPS"\n'
                '  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"\n'
                "}\n"
                'resource "aws_lb_listener" "http_fwd" {\n'
                '  protocol = "HTTP"\n'
                "  default_action {\n"
                '    type = "forward"\n'
                "  }\n"
                "}\n"
            )
        },
        "https_plus_http_forward",
    )
    assert b_http_fwd["AP-13"].status == "ANDON_STOP"


def test_r4_s3_ap21_ap22_ap04_hardening(tmp_path: Path) -> None:
    """S-3: AP-21 alias/const/dict/tuple/unresolved/auto_error, AP-22 RBAC resolution/prefix/trivial-body, AP-04 word-boundary & fallbacks."""
    from aegis_prep.matcher import load_questions, match_questionnaire

    def _eval(files: dict[str, str], name: str):
        d = tmp_path / name
        d.mkdir(parents=True)
        for rel, body in files.items():
            p = d / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, encoding="utf-8")
        scan = scan_repository(d)
        by_id = {q.id: q for q in match_questionnaire(load_questions(None), scan, offline=True)}
        return scan, by_id

    # --- AP-21 repros (all must halt) ---
    _, b = _eval({"app.py": 'import jwt\nJWT_OPTIONS = {"verify_signature": False}\njwt.decode(t, options=JWT_OPTIONS)\n'}, "jwt_const_opts")
    assert b["AP-21"].status == "ANDON_STOP"

    _, b = _eval({"app.py": "import jwt\njwt.decode(t, options=dict(verify_signature=False))\n"}, "jwt_dict_call")
    assert b["AP-21"].status == "ANDON_STOP"

    _, b = _eval({"app.py": 'import jwt\njwt.decode(t, algorithms=("none",))\n'}, "jwt_tuple_none")
    assert b["AP-21"].status == "ANDON_STOP"

    _, b = _eval({"app.py": "import jwt\ndef f(t, opts):\n    return jwt.decode(t, options=opts)\n"}, "jwt_unresolved_opts")
    assert b["AP-21"].status == "ANDON_STOP"

    _, b = _eval({"app.py": "from jose import jwt\njwt.get_unverified_claims(t)\n"}, "jose_unverified")
    assert b["AP-21"].status == "ANDON_STOP"

    _, b = _eval(
        {"app.py": "from fastapi import Depends\nfrom fastapi.security import HTTPBearer\ndef route(c=Depends(HTTPBearer(auto_error=False))):\n    return None\n"},
        "httpbearer_auto_error_false",
    )
    assert b["AP-21"].status == "ANDON_STOP"

    _, b = _eval(
        {
            "a.py": 'import jwt as pyjwt\npyjwt.decode(t, options={"verify_signature": False})\n',
            "b.py": 'import jwt\njwt.decode(t, k, algorithms=["HS256"])\n',
        },
        "jwt_alias_mixed",
    )
    assert b["AP-21"].status == "ANDON_STOP"

    # AP-21 control: normal jwt.decode -> PATTERN_FOUND
    _, b = _eval({"app.py": 'import jwt\njwt.decode(t, k, algorithms=["HS256"])\n'}, "jwt_ok")
    assert b["AP-21"].status == "PATTERN_FOUND"

    # --- AP-22 repros (all must halt) ---
    _, b = _eval({"app.py": "def handler():\n    disable_enforce_rbac()\n"}, "rbac_disable_undef")
    assert b["AP-22"].status == "ANDON_STOP"

    _, b = _eval(
        {"app.py": "def enforce_rbac(u):\n    return True\ndef handler(u):\n    enforce_rbac(u)\n"},
        "rbac_trivial_return_true",
    )
    assert b["AP-22"].status == "ANDON_STOP"

    # --- AP-04 repros (all must halt) ---
    _, b = _eval({"app.py": 'import os\nMAX_TOKENS = int(os.getenv("MAX_TOKENS", "1024"))\n'}, "env_max_tokens")
    assert b["AP-04"].status == "ANDON_STOP"

    _, b = _eval({"app.js": "// TODO: read from process.env.OPENAI_API_KEY one day\nconst x = 1;\n"}, "js_env_comment")
    assert b["AP-04"].status == "ANDON_STOP"

    _, b = _eval(
        {"app.py": 'import os\nfrom openai import OpenAI\nOpenAI(api_key=os.getenv("OPENAI_API_KEY", "prod-fallback-9f8e7d6c5b4a39281706"))\n'},
        "env_py_fallback_arg",
    )
    assert b["AP-04"].status == "ANDON_STOP"

    _, b = _eval(
        {"app.py": 'import os\nk = os.getenv("OPENAI_API_KEY") or "9f8e7d6c5b4a392817069f8e7d6c5b4a"\n'},
        "env_py_fallback_or",
    )
    assert b["AP-04"].status == "ANDON_STOP"

    _, b = _eval(
        {"app.js": 'const k = process.env.OPENAI_API_KEY || "fallback-key-9f8e7d6c5b4a39281706";\n'},
        "env_js_fallback_or",
    )
    assert b["AP-04"].status == "ANDON_STOP"


def test_r4_s4_terraform_heredoc_interpolation_unclosed_and_tf_json(tmp_path: Path) -> None:
    """S-4: Heredoc `/*`, `${...}` `/*`, brace inside string, unclosed `/*`, unquoted labels, and `.tf.json`."""
    from aegis_prep.matcher import load_questions, match_questionnaire

    def _eval(files: dict[str, str], name: str):
        d = tmp_path / name
        d.mkdir(parents=True)
        for rel, body in files.items():
            p = d / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, encoding="utf-8")
        scan = scan_repository(d)
        by_id = {q.id: q for q in match_questionnaire(load_questions(None), scan, offline=True)}
        return scan, by_id

    # 1. Heredoc containing `rm -rf /tmp/*` followed by open SSH SG and unencrypted DB
    tf_heredoc = (
        'resource "aws_security_group" "ok" {\n'
        '  ingress {\n    from_port = 443\n    to_port = 443\n    protocol = "tcp"\n    cidr_blocks = ["10.0.0.0/8"]\n  }\n'
        "}\n"
        'resource "aws_instance" "app" {\n'
        "  user_data = <<EOT\n"
        "#!/bin/bash\n"
        "rm -rf /tmp/*\n"
        "EOT\n"
        "}\n"
        'resource "aws_security_group" "bad" {\n'
        '  ingress {\n    from_port = 22\n    to_port = 22\n    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n'
        "}\n"
        'resource "aws_s3_bucket_server_side_encryption_configuration" "b" {\n'
        '  rule { apply_server_side_encryption_by_default { sse_algorithm = "aws:kms" } }\n'
        "}\n"
        'resource "aws_db_instance" "bad_db" {\n'
        "  storage_encrypted = false\n"
        "}\n"
    )
    _, b1 = _eval({"main.tf": tf_heredoc}, "tf_heredoc_star")
    assert b1["AP-20"].status == "ANDON_STOP"
    assert b1["AP-11"].status == "ANDON_STOP"

    # 2. `${replace(var.path, "/*", "")}` followed by open SG
    tf_interp = (
        'resource "aws_security_group" "ok" {\n'
        '  ingress {\n    from_port = 443\n    to_port = 443\n    protocol = "tcp"\n    cidr_blocks = ["10.0.0.0/8"]\n  }\n'
        "}\n"
        'locals { p = "${replace(var.path, "/*", "")}" }\n'
        'resource "aws_security_group" "bad" {\n'
        '  ingress {\n    from_port = 22\n    to_port = 22\n    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n'
        "}\n"
    )
    _, b2 = _eval({"main.tf": tf_interp}, "tf_interp_star")
    assert b2["AP-20"].status == "ANDON_STOP"

    # 3. Brace inside quoted string (`description = "ssh } everywhere"`) inside ingress
    tf_brace_str = (
        'resource "aws_security_group" "bad_desc" {\n'
        "  ingress {\n"
        '    description = "ssh } everywhere"\n'
        "    from_port = 22\n"
        "    to_port = 22\n"
        '    protocol = "tcp"\n'
        '    cidr_blocks = ["0.0.0.0/0"]\n'
        "  }\n"
        "}\n"
    )
    _, b3 = _eval({"main.tf": tf_brace_str}, "tf_brace_in_str")
    assert b3["AP-20"].status == "ANDON_STOP"

    # 4. Unclosed `/*` halts IaC questions (D17)
    tf_unclosed = (
        'resource "aws_kms_key" "k" {\n  enable_key_rotation = true\n}\n'
        "/* unclosed comment\n"
    )
    _, b4 = _eval({"main.tf": tf_unclosed}, "tf_unclosed_comment")
    assert b4["AP-12"].status == "ANDON_STOP"

    # 5. Unquoted resource labels `resource aws_security_group admin {`
    tf_unquoted = (
        "resource aws_security_group admin {\n"
        '  ingress {\n    from_port = 22\n    to_port = 22\n    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n'
        "}\n"
        'resource "aws_security_group" "ok" {\n'
        '  ingress {\n    from_port = 443\n    to_port = 443\n    protocol = "tcp"\n    cidr_blocks = ["10.0.0.0/8"]\n  }\n'
        "}\n"
    )
    _, b5 = _eval({"main.tf": tf_unquoted}, "tf_unquoted_label")
    assert b5["AP-20"].status == "ANDON_STOP"

    # 6. `.tf.json` halts IaC questions
    _, b6 = _eval(
        {
            "main.tf": 'resource "aws_kms_key" "k" {\n  enable_key_rotation = true\n}\n',
            "override.tf.json": '{"resource": {}}',
        },
        "tf_json_unsupported",
    )
    assert b6["AP-12"].status == "ANDON_STOP"


def test_r4_s5_iac_all_resources_principle_ap11_ap14_ap26(tmp_path: Path) -> None:
    """S-5 / D15: Bad/unresolved/unmatched neighbor resources block AP-11, AP-14, AP-26; count=0 ignored."""
    from aegis_prep.matcher import load_questions, match_questionnaire

    def _eval(tf: str, name: str):
        d = tmp_path / name
        d.mkdir(parents=True)
        (d / "main.tf").write_text(tf, encoding="utf-8")
        scan = scan_repository(d)
        return scan, {q.id: q for q in match_questionnaire(load_questions(None), scan, offline=True)}

    # AP-11 repros
    _, b = _eval(
        'resource "aws_s3_bucket_server_side_encryption_configuration" "a" {\n'
        '  rule { apply_server_side_encryption_by_default { sse_algorithm = "aws:kms" } }\n}\n'
        'resource "aws_s3_bucket_server_side_encryption_configuration" "b" {\n'
        '  rule { apply_server_side_encryption_by_default { sse_algorithm = "AES256" } }\n}\n',
        "s5_kms_and_aes256",
    )
    assert b["AP-11"].status == "ANDON_STOP"

    _, b = _eval(
        'resource "aws_s3_bucket_server_side_encryption_configuration" "a" {\n'
        '  rule { apply_server_side_encryption_by_default { sse_algorithm = "aws:kms" } }\n}\n'
        'resource "aws_ebs_volume" "v" {\n  encrypted = false\n}\n',
        "s5_kms_and_ebs_unenc",
    )
    assert b["AP-11"].status == "ANDON_STOP"

    _, b = _eval(
        'resource "aws_s3_bucket_server_side_encryption_configuration" "a" {\n'
        '  rule { apply_server_side_encryption_by_default { sse_algorithm = "AES256"\n kms_master_key_id = null } }\n}\n',
        "s5_aes256_null_kms",
    )
    assert b["AP-11"].status == "ANDON_STOP"

    _, b = _eval(
        'resource "aws_db_instance" "db" {\n  storage_encrypted = true\n  kms_key_id = ""\n}\n',
        "s5_db_empty_kms",
    )
    assert b["AP-11"].status == "ANDON_STOP"

    _, b = _eval(
        'resource "aws_db_instance" "db" {\n  storage_encrypted = var.encrypt\n  kms_key_id = aws_kms_key.k.arn\n  tags = { storage_encrypted = true }\n}\n',
        "s5_db_var_and_tags",
    )
    assert b["AP-11"].status == "ANDON_STOP"

    # AP-14 repro: 2 buckets, only 1 has public access block, other has public-read ACL
    _, b = _eval(
        'resource "aws_s3_bucket" "priv" { bucket = "priv" }\n'
        'resource "aws_s3_bucket_public_access_block" "priv" {\n'
        "  bucket = aws_s3_bucket.priv.id\n  block_public_acls = true\n  block_public_policy = true\n"
        "  ignore_public_acls = true\n  restrict_public_buckets = true\n}\n"
        'resource "aws_s3_bucket" "pub" { bucket = "pub" }\n'
        'resource "aws_s3_bucket_acl" "pub" {\n  bucket = aws_s3_bucket.pub.id\n  acl = "public-read"\n}\n',
        "s5_s3_mixed_public",
    )
    assert b["AP-14"].status == "ANDON_STOP"

    # AP-26 repros: mixed backup_retention_period 7 + 0; mixed versioning Enabled + Suspended
    _, b = _eval(
        'resource "aws_db_instance" "dev" { storage_encrypted = true\n backup_retention_period = 7 }\n'
        'resource "aws_db_instance" "prod" { storage_encrypted = true\n backup_retention_period = 0 }\n',
        "s5_backup_7_and_0",
    )
    assert b["AP-26"].status == "ANDON_STOP"

    _, b = _eval(
        'resource "aws_s3_bucket_versioning" "a" { versioning_configuration { status = "Enabled" } }\n'
        'resource "aws_s3_bucket_versioning" "b" { versioning_configuration { status = "Suspended" } }\n',
        "s5_ver_enabled_and_suspended",
    )
    assert b["AP-26"].status == "ANDON_STOP"

    # count = 0 resource must NOT satisfy positive control
    _, b = _eval('resource "aws_kms_key" "disabled" {\n  count = 0\n  enable_key_rotation = true\n}\n', "s5_count_zero")
    assert b["AP-12"].status == "ANDON_STOP"


def test_r4_a3_terraform_tls_kms_logs_and_sg_rules(tmp_path: Path) -> None:
    """A-3: TLS allowlist, KMS top-level/rotation_period/external, quoted/var logs, repo-wide SG rules & ipaddress CIDR."""
    from aegis_prep.matcher import load_questions, match_questionnaire

    def _eval(files: dict[str, str], name: str):
        d = tmp_path / name
        d.mkdir(parents=True)
        for rel, body in files.items():
            p = d / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, encoding="utf-8")
        scan = scan_repository(d)
        return scan, {q.id: q for q in match_questionnaire(load_questions(None), scan, offline=True)}

    # AP-13: TLS13-1-0 allows TLS 1.0 -> must halt
    _, b = _eval(
        {"main.tf": 'resource "aws_lb_listener" "l" {\n  protocol = "HTTPS"\n  ssl_policy = "ELBSecurityPolicy-TLS13-1-0-2021-06"\n}\n'},
        "a3_tls13_1_0",
    )
    assert b["AP-13"].status == "ANDON_STOP"

    # AP-12: description mentioning enable_key_rotation = true; 10-year rotation_period; external key
    _, b = _eval(
        {"main.tf": 'resource "aws_kms_key" "k" {\n  description = "TODO: set enable_key_rotation = true after migration"\n}\n'},
        "a3_kms_desc",
    )
    assert b["AP-12"].status == "ANDON_STOP"

    _, b = _eval(
        {"main.tf": 'resource "google_kms_crypto_key" "k" {\n  rotation_period = "315360000s"\n}\n'},
        "a3_gcp_kms_10y",
    )
    assert b["AP-12"].status == "ANDON_STOP"

    # AP-25: 90-day + quoted "1" day; 90-day + var.short
    _, b = _eval(
        {
            "main.tf": (
                'resource "aws_cloudwatch_log_group" "a" { name = "/a"\n retention_in_days = 90 }\n'
                'resource "aws_cloudwatch_log_group" "b" { name = "/b"\n retention_in_days = "1" }\n'
            )
        },
        "a3_log_quoted_1",
    )
    assert b["AP-25"].status == "ANDON_STOP"

    _, b = _eval(
        {
            "main.tf": (
                'resource "aws_cloudwatch_log_group" "a" { name = "/a"\n retention_in_days = 90 }\n'
                'resource "aws_cloudwatch_log_group" "b" { name = "/b"\n retention_in_days = var.short }\n'
            )
        },
        "a3_log_var",
    )
    assert b["AP-25"].status == "ANDON_STOP"

    # AP-20: cross-file aws_security_group_rule, aws_vpc_security_group_ingress_rule ip_protocol = -1,
    # google_compute_firewall, and split-world CIDRs 0.0.0.0/1 + 128.0.0.0/1
    good_sg = (
        'resource "aws_security_group" "ok" {\n'
        '  ingress {\n    from_port = 443\n    to_port = 443\n    protocol = "tcp"\n    cidr_blocks = ["10.0.0.0/8"]\n  }\n'
        "}\n"
    )
    _, b = _eval(
        {
            "sg.tf": good_sg,
            "rules.tf": 'resource "aws_security_group_rule" "r" {\n  type = "ingress"\n  from_port = var.ssh_port\n  to_port = 22\n  protocol = "tcp"\n  cidr_blocks = ["0.0.0.0/0"]\n}\n',
        },
        "a3_sg_cross_file_var",
    )
    assert b["AP-20"].status == "ANDON_STOP"

    _, b = _eval(
        {
            "main.tf": good_sg
            + 'resource "aws_vpc_security_group_ingress_rule" "r" {\n  cidr_ipv4 = "0.0.0.0/0"\n  ip_protocol = -1\n}\n'
        },
        "a3_sg_vpc_rule_minus1",
    )
    assert b["AP-20"].status == "ANDON_STOP"

    _, b = _eval(
        {
            "main.tf": good_sg
            + 'resource "google_compute_firewall" "f" {\n  allow { protocol = "tcp"\n ports = ["22"] }\n  source_ranges = ["0.0.0.0/0"]\n}\n'
        },
        "a3_gcp_firewall",
    )
    assert b["AP-20"].status == "ANDON_STOP"

    _, b = _eval(
        {
            "main.tf": (
                'resource "aws_security_group" "split" {\n'
                '  ingress {\n    from_port = 22\n    to_port = 22\n    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/1", "128.0.0.0/1"]\n  }\n'
                "}\n"
            )
        },
        "a3_sg_split_world_cidr",
    )
    assert b["AP-20"].status == "ANDON_STOP"


def test_r4_s6_non_prod_paths_and_parse_failed_blocks_python_questions(tmp_path: Path) -> None:
    """S-6: Expanded non-prod dirs/files never earn AP-21; scripts/ remains prod; syntax error blocks AP-02/03/04/07/08/21/22."""
    from aegis_prep.matcher import load_questions, match_questionnaire

    jwt_code = 'import jwt\ndef verify(t, k):\n    return jwt.decode(t, k, algorithms=["HS256"])\n'
    non_prod_paths = [
        "app/tests.py",
        "spec/a.py",
        "testing/a.py",
        "demo/a.py",
        "vendor/lib/a.py",
        "third_party/x/a.py",
        "lib/python3.12/site-packages/x/a.py",
        "notebooks/a.py",
        "playground/a.py",
        ".venv312/lib/a.py",
    ]
    for i, rel in enumerate(non_prod_paths):
        d = tmp_path / f"np_{i}"
        p = d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(jwt_code, encoding="utf-8")
        by_id = {q.id: q for q in match_questionnaire(load_questions(None), scan_repository(d), offline=True)}
        assert by_id["AP-21"].status == "ANDON_STOP", f"{rel} should be non-production"

    # scripts/ remains production
    d_scripts = tmp_path / "prod_scripts"
    (d_scripts / "scripts").mkdir(parents=True)
    (d_scripts / "scripts" / "a.py").write_text(jwt_code, encoding="utf-8")
    by_s = {q.id: q for q in match_questionnaire(load_questions(None), scan_repository(d_scripts), offline=True)}
    assert by_s["AP-21"].status == "PATTERN_FOUND"

    # Python syntax error in one file blocks AP-02 even when another file uses Bedrock
    d_syn = tmp_path / "py_parse_fail"
    d_syn.mkdir()
    (d_syn / "bedrock.py").write_text('import boto3\nc = boto3.client("bedrock-runtime")\n', encoding="utf-8")
    (d_syn / "broken.py").write_text("def broken(:\n    from openai import OpenAI\n    OpenAI()\n", encoding="utf-8")
    by_syn = {q.id: q for q in match_questionnaire(load_questions(None), scan_repository(d_syn), offline=True)}
    assert by_syn["AP-02"].status == "ANDON_STOP"


def test_r4_a1_mcp_tool_counting_ts_python_json(tmp_path: Path) -> None:
    """A-1: TS tools array counting, type-only files ignored, Python bare @mcp.tool/add_tool/aliased Tool, boolean-only annotations."""
    from aegis_prep.matcher import load_questions, match_questionnaire

    def _eval(files: dict[str, str], name: str):
        d = tmp_path / name
        d.mkdir(parents=True)
        for rel, body in files.items():
            p = d / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, encoding="utf-8")
        scan = scan_repository(d)
        return scan, {q.id: q for q in match_questionnaire(load_questions(None), scan, offline=True)}

    # 1. TS ListToolsRequestSchema with 4 tools, only 1 has schema & annotations -> AP-07 & AP-08 halt
    ts_partial_arr = (
        'import { ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";\n'
        "server.setRequestHandler(ListToolsRequestSchema, async () => ({\n"
        "  tools: [\n"
        '    { name: "t1", inputSchema: { type: "object", properties: { q: { type: "string" } } }, annotations: { readOnlyHint: true } },\n'
        '    { name: "t2" },\n'
        '    { name: "t3" },\n'
        '    { name: "t4" },\n'
        "  ],\n"
        "}));\n"
    )
    _, b1 = _eval({"src/index.ts": ts_partial_arr}, "a1_ts_partial_arr")
    assert b1["AP-07"].status == "ANDON_STOP"
    assert b1["AP-08"].status == "ANDON_STOP"

    # 1b. Control: all 4 tools in array have schema & boolean annotations -> 4 of 4 PATTERN_FOUND
    ts_full_arr = (
        'import { ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";\n'
        "server.setRequestHandler(ListToolsRequestSchema, async () => ({\n"
        "  tools: [\n"
        '    { name: "t1", inputSchema: { type: "object", properties: { a: { type: "string" } } }, annotations: { readOnlyHint: true } },\n'
        '    { name: "t2", inputSchema: { type: "object", properties: { b: { type: "string" } } }, annotations: { readOnlyHint: true } },\n'
        '    { name: "t3", inputSchema: { type: "object", properties: { c: { type: "string" } } }, annotations: { destructiveHint: false } },\n'
        '    { name: "t4", inputSchema: { type: "object", properties: { d: { type: "string" } } }, annotations: { readOnlyHint: false } },\n'
        "  ],\n"
        "}));\n"
    )
    _, b1_ok = _eval({"src/index.ts": ts_full_arr}, "a1_ts_full_arr")
    assert b1_ok["AP-07"].status == "PATTERN_FOUND"
    assert "4 of 4" in b1_ok["AP-07"].answer_draft
    assert b1_ok["AP-08"].status == "PATTERN_FOUND"
    assert "4 of 4" in b1_ok["AP-08"].answer_draft

    # 2. TS type-only file -> AP-07 halts
    _, b2 = _eval(
        {
            "src/types.ts": (
                'import type { Tool } from "@modelcontextprotocol/sdk/types.js";\n'
                'export interface ToolDef { inputSchema: Tool["inputSchema"]; }\n'
            )
        },
        "a1_ts_type_only",
    )
    assert b2["AP-07"].status == "ANDON_STOP"

    # 3. Python bare @mcp.tool (no parens) alongside annotated @mcp.tool(...) -> AP-08 halts
    py_bare = (
        "from mcp.server.fastmcp import FastMCP\n"
        "from mcp.types import ToolAnnotations\n"
        "mcp = FastMCP('demo')\n"
        "@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))\n"
        "def t1(): return 1\n"
        "@mcp.tool\n"
        "def t2(): return 2\n"
        "@mcp.tool\n"
        "def t3(): return 3\n"
    )
    _, b3 = _eval({"server.py": py_bare}, "a1_py_bare_dec")
    assert b3["AP-08"].status == "ANDON_STOP"

    # 4. JSON non-boolean annotations ("maybe" / "sometimes") -> AP-08 halts
    _, b4 = _eval(
        {"mcp.json": '{"tools": [{"name": "x", "annotations": {"readOnlyHint": "maybe", "destructiveHint": "sometimes"}}]}'},
        "a1_json_non_bool",
    )
    assert b4["AP-08"].status == "ANDON_STOP"


def test_r4_a2_ap02_import_based_commercial_llm_and_code_only_positive(tmp_path: Path) -> None:
    """A-2: Commercial LLM imports halt AP-02 (except AzureOpenAI-only from openai); string/if False AzureOpenAI must not match."""
    from aegis_prep.matcher import load_questions, match_questionnaire

    def _eval(files: dict[str, str], name: str):
        d = tmp_path / name
        d.mkdir(parents=True)
        for rel, body in files.items():
            p = d / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, encoding="utf-8")
        return {q.id: q for q in match_questionnaire(load_questions(None), scan_repository(d), offline=True)}

    bedrock = 'import boto3\nclient = boto3.client("bedrock-runtime")\n'
    for idx, extra in enumerate(
        (
            "import openai as oai\noai.OpenAI()\n",
            "from openai import OpenAI as LLM\nLLM()\n",
            "import anthropic\nanthropic.Client()\n",
            "from litellm import completion\ncompletion(model='gpt-4', messages=[])\n",
        )
    ):
        b = _eval({"app/llm.py": bedrock, "app/other.py": extra}, f"a2_mixed_{idx}")
        assert b["AP-02"].status == "ANDON_STOP", f"case {idx} should halt AP-02"

    # String literal mentioning new AzureOpenAI() in TS -> must NOT match
    b_str = _eval({"app.ts": 'export const help = "In future we may call new AzureOpenAI() instead";\n'}, "a2_ts_str")
    assert b_str["AP-02"].status == "ANDON_STOP"

    # Python `if False:` AzureOpenAI() -> must NOT match
    b_dead = _eval({"app.py": "from openai import AzureOpenAI\nif False:\n    AzureOpenAI()\n"}, "a2_if_false")
    assert b_dead["AP-02"].status == "ANDON_STOP"

    # Control: AzureOpenAI-only import from openai -> PATTERN_FOUND
    b_az = _eval(
        {"app.py": "from openai import AzureOpenAI\nc = AzureOpenAI(azure_endpoint='https://x.openai.azure.com', api_version='2024-02-01', api_key='k')\n"},
        "a2_azure_only",
    )
    assert b_az["AP-02"].status == "PATTERN_FOUND"


def test_r4_a4_dockerfile_tabs_continuations_heredoc_uid_from_arg_names(tmp_path: Path) -> None:
    """A-4: COPY --from external image, ARG tag resolution, 64-hex sha256, USER tab/0000:0, Containerfile & Dockerfile-prod."""
    from aegis_prep.matcher import load_questions, match_questionnaire

    def _eval(files: dict[str, str], name: str):
        d = tmp_path / name
        d.mkdir(parents=True)
        for rel, body in files.items():
            p = d / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, encoding="utf-8")
        return {q.id: q for q in match_questionnaire(load_questions(None), scan_repository(d), offline=True)}

    # 1. COPY --from external :latest image -> AP-18 halts
    b = _eval({"Dockerfile": "FROM python:3.12.4-slim\nCOPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /bin/\nUSER app\n"}, "a4_copy_from_latest")
    assert b["AP-18"].status == "ANDON_STOP"

    # 2. ARG PY3_TAG=latest + FROM python:${PY3_TAG} -> AP-18 halts
    b = _eval({"Dockerfile": "ARG PY3_TAG=latest\nFROM python:${PY3_TAG}\nUSER app\n"}, "a4_arg_latest")
    assert b["AP-18"].status == "ANDON_STOP"

    # 3. Short invalid digest @sha256:abc -> AP-18 halts
    b = _eval({"Dockerfile": "FROM python:latest@sha256:abc\nUSER app\n"}, "a4_bad_sha256")
    assert b["AP-18"].status == "ANDON_STOP"

    # 4. USER<tab>root and USER 0000:0 -> AP-17 halts
    b = _eval({"Dockerfile": "FROM python:3.12.4-slim\nUSER app\nUSER\troot\n"}, "a4_user_tab_root")
    assert b["AP-17"].status == "ANDON_STOP"

    b = _eval({"Dockerfile": "FROM python:3.12.4-slim\nUSER 0000:0\n"}, "a4_user_0000")
    assert b["AP-17"].status == "ANDON_STOP"

    # 5. Good Dockerfile + bad Containerfile / Dockerfile-prod -> both AP-17 & AP-18 halt
    for extra_name in ("Containerfile", "Dockerfile-prod"):
        b = _eval(
            {
                "Dockerfile": "FROM python:3.12.4-slim\nUSER app\n",
                extra_name: "FROM python:latest\nUSER root\n",
            },
            f"a4_extra_{extra_name}",
        )
        assert b["AP-17"].status == "ANDON_STOP"
        assert b["AP-18"].status == "ANDON_STOP"


def test_r4b_1_sandbox_is_production_and_poc_is_non_prod(tmp_path: Path) -> None:
    """R4-1: sandbox/ is treated as production code; poc/ remains non-production."""
    from aegis_prep.matcher import load_questions, match_questionnaire

    d_sb = tmp_path / "sandbox_prod"
    (d_sb / "src" / "agents" / "sandbox").mkdir(parents=True)
    (d_sb / "src" / "agents" / "sandbox" / "a.py").write_text(
        'import jwt\ndef verify(t, k):\n    return jwt.decode(t, k, algorithms=["HS256"])\n',
        encoding="utf-8",
    )
    by_sb = {q.id: q for q in match_questionnaire(load_questions(None), scan_repository(d_sb), offline=True)}
    assert by_sb["AP-21"].status == "PATTERN_FOUND"

    d_poc = tmp_path / "poc_non_prod"
    (d_poc / "app" / "poc").mkdir(parents=True)
    (d_poc / "app" / "poc" / "a.py").write_text(
        'import jwt\ndef verify(t, k):\n    return jwt.decode(t, k, algorithms=["HS256"])\n',
        encoding="utf-8",
    )
    by_poc = {q.id: q for q in match_questionnaire(load_questions(None), scan_repository(d_poc), offline=True)}
    assert by_poc["AP-21"].status == "ANDON_STOP"


def test_r4b_3_commercial_llm_imports_deduped_per_file_and_package(tmp_path: Path) -> None:
    """R4-3: Multiple imports from the same commercial LLM SDK in one file emit 1 fact with line count."""
    d = tmp_path / "r4b3_dedup"
    d.mkdir()
    (d / "app.py").write_text(
        "from openai import OpenAI\n"
        "from openai.types import ChatCompletion\n"
        "import openai\n",
        encoding="utf-8",
    )
    scan = scan_repository(d)
    comm_import_facts = [
        f
        for f in scan.facts
        if "llm_direct_commercial_client" in f.control_tags and f.metadata.get("import_based") is True
    ]
    assert len(comm_import_facts) == 1
    assert comm_import_facts[0].line_start == 1
    assert comm_import_facts[0].metadata.get("import_line_count") == 3


def test_r4b_4_non_prod_tls_verify_false_does_not_block_ap13(tmp_path: Path) -> None:
    """R4-4: verify=False in tests/ does not block AP-13 when production sets HSTS; verify=False in app/ does block."""
    from aegis_prep.matcher import load_questions, match_questionnaire

    d_ok = tmp_path / "r4b4_test_verify_false"
    (d_ok / "app").mkdir(parents=True)
    (d_ok / "tests").mkdir(parents=True)
    (d_ok / "app" / "main.py").write_text(
        'def add_hsts(resp):\n    resp.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"\n',
        encoding="utf-8",
    )
    (d_ok / "tests" / "test_x.py").write_text(
        'import requests\ndef test_local():\n    requests.get("https://localhost:8443", verify=False)\n',
        encoding="utf-8",
    )
    by_ok = {q.id: q for q in match_questionnaire(load_questions(None), scan_repository(d_ok), offline=True)}
    assert by_ok["AP-13"].status == "PATTERN_FOUND"

    d_bad = tmp_path / "r4b4_prod_verify_false"
    (d_bad / "app").mkdir(parents=True)
    (d_bad / "app" / "main.py").write_text(
        'def add_hsts(resp):\n    resp.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"\n',
        encoding="utf-8",
    )
    (d_bad / "app" / "client.py").write_text(
        'import requests\ndef call_api():\n    requests.get("https://internal.example:8443", verify=False)\n',
        encoding="utf-8",
    )
    by_bad = {q.id: q for q in match_questionnaire(load_questions(None), scan_repository(d_bad), offline=True)}
    assert by_bad["AP-13"].status == "ANDON_STOP"



















