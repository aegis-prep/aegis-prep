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
    assert "no_dangerous_exec_detected" in safe_tags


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

    # Case 2: SSH restricted to 10.0.0.0/8 in ingress + unrestricted 0.0.0.0/0 egress -> VERIFIED (egress ignored)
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
    assert q2.status == "VERIFIED"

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
    assert clean_scan.repository["git_dirty"] is False
    clean_html = build_html_report(clean_scan, [])
    assert "(clean)" in clean_html

    (repo_dir / "app.py").write_text("x = 2\n", encoding="utf-8")
    dirty_scan = scan_repository(repo_dir)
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






