"""Dedicated Round 5 regression tests for every S-rank item (R5-1..5, R5-12..18, R5-26..33, R5-42..47) plus R5-54 & R5-55."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

from aegis_prep.cli import main, run_scan
from aegis_prep.extractor import scan_repository
from aegis_prep.matcher import load_questions, match_questionnaire


def _scan_and_match(tmp_path: Path, name: str, files: dict[str, str | bytes]):
    repo = tmp_path / name
    repo.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            p.write_bytes(content)
        else:
            p.write_text(content, encoding="utf-8")
    scan = scan_repository(repo)
    by_id = {q.id: q for q in match_questionnaire(load_questions(None), scan, offline=True)}
    return scan, by_id


# --- Part 1 S-rank (R5-1 .. R5-5) ---


def test_r5_1_mcp_tool_count_excludes_tool_annotations_and_resolves_const(tmp_path: Path) -> None:
    """R5-1: ToolAnnotations(...) value objects are not counted as tools; file-wide TS const config resolves."""
    ts_code = (
        'import { McpServer } from "@modelcontextprotocol/server";\n'
        'const config = {\n'
        '  inputSchema: { type: "object", properties: { q: { type: "string" } } },\n'
        '  annotations: { readOnlyHint: true, destructiveHint: false },\n'
        '};\n'
        + "// filler\n" * 40
        + 'export function reg(server: McpServer) {\n'
        '  server.registerTool("search", config, async (args) => ({ content: [] }));\n'
        '}\n'
    )
    py_code = (
        'from mcp.types import Tool, ToolAnnotations\n'
        'READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False)\n'
        't = Tool(name="status", inputSchema={"type": "object", "properties": {"id": {"type": "string"}}}, annotations=READ_ONLY)\n'
    )
    scan, by_id = _scan_and_match(tmp_path, "r5_1", {"src/search.ts": ts_code, "app/tools.py": py_code})
    tool_facts = [f for f in scan.facts if "mcp_tool_defined" in f.control_tags]
    assert len(tool_facts) == 2
    assert by_id["AP-07"].status == "PATTERN_FOUND"
    assert by_id["AP-08"].status == "PATTERN_FOUND"


def test_r5_2_hardcoded_secret_kpi_distinct_from_masked_values(tmp_path: Path, capsys) -> None:
    """R5-2: OAuth2PasswordBearer(tokenUrl=...) reports 0 hardcoded credential matches."""
    repo = tmp_path / "r5_2"
    repo.mkdir()
    (repo / "auth.py").write_text(
        'from fastapi.security import OAuth2PasswordBearer\n'
        'oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/token")\n',
        encoding="utf-8",
    )
    out = tmp_path / "out_r5_2"
    assert main(["scan", "--repo", str(repo), "--out", str(out), "--include-snippets"]) == 0
    stdout = capsys.readouterr().out
    data = json.loads((out / "scan_facts.json").read_text(encoding="utf-8"))
    assert data["stats"]["hardcoded_secrets_detected"] == 0
    assert "0 hardcoded-credential pattern match(es)" in stdout
    assert "secret redaction(s)" not in stdout


def test_r5_3_subprocess_typed_list_var_not_misreported_as_shell_true(tmp_path: Path) -> None:
    """R5-3: Parameterized list variable argv is not flagged as dangerous_execution / shell=True."""
    py_code = (
        "import subprocess\n"
        "def run_check(cmd: list[str]):\n"
        "    fixed = ['git', 'status']\n"
        "    subprocess.run(fixed, check=True)\n"
        "    subprocess.run(cmd, check=True)\n"
    )
    scan, by_id = _scan_and_match(tmp_path, "r5_3", {"app/runner.py": py_code})
    assert not any("dangerous_execution" in f.control_tags for f in scan.facts)
    assert any("subprocess_parameterized" in f.control_tags for f in scan.facts)
    assert by_id["AP-09"].status == "ANDON_STOP"


def test_r5_4_ap04_cites_concrete_env_lookup_file_and_line(tmp_path: Path) -> None:
    """R5-4: AP-04 cites concrete file:line env lookup locations (domain=secret_management)."""
    py_code = "import os\nKEY = os.environ['OPENAI_API_KEY']\n"
    _, by_id = _scan_and_match(tmp_path, "r5_4", {"app/config.py": py_code})
    assert by_id["AP-04"].status == "PATTERN_FOUND"
    assert any(c.file_path == "app/config.py" and c.line_start == 2 for c in by_id["AP-04"].citations)
    assert all(c.domain == "secret_management" for c in by_id["AP-04"].citations)


def test_r5_5_explicit_encryption_and_tls_disablement_across_resources(tmp_path: Path) -> None:
    """R5-5: Explicit encryption/TLS disablement on ElastiCache/OpenSearch/psycopg2 halts AP-11 & AP-13."""
    base_tf = (
        'resource "aws_db_instance" "ok" {\n  storage_encrypted = true\n  kms_key_id = "arn:aws:kms:us-east-1:111122223333:key/a"\n}\n'
        'resource "aws_lb_listener" "https" {\n  protocol = "HTTPS"\n  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"\n}\n'
    )
    bad_tf = base_tf + (
        'resource "aws_elasticache_replication_group" "cache" {\n'
        '  at_rest_encryption_enabled = false\n'
        '  transit_encryption_enabled = false\n'
        '}\n'
    )
    _, by_id = _scan_and_match(tmp_path, "r5_5_tf", {"main.tf": bad_tf})
    assert by_id["AP-11"].status == "ANDON_STOP"
    assert by_id["AP-13"].status == "ANDON_STOP"

    _, by_pg = _scan_and_match(
        tmp_path,
        "r5_5_pg",
        {"main.tf": base_tf, "app/db.py": 'import psycopg2\nconn = psycopg2.connect(host="db", sslmode="disable")\n'},
    )
    assert by_pg["AP-13"].status == "ANDON_STOP"


# --- Part 2 App-Code S-rank (R5-12 .. R5-18) ---


def test_r5_12_verify_false_no_unbound_local_crash(tmp_path: Path) -> None:
    """R5-12: boto3.client('s3', verify=False) does not raise UnboundLocalError and halts AP-13."""
    _, by_id = _scan_and_match(
        tmp_path,
        "r5_12",
        {
            "main.tf": 'resource "aws_lb_listener" "h" {\n  protocol = "HTTPS"\n  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"\n}\n',
            "app/s3.py": 'import boto3\nc = boto3.client("s3", verify=False)\n',
        },
    )
    assert by_id["AP-13"].status == "ANDON_STOP"


def test_r5_13_tls_disablement_variants_and_hsts_min_180_days(tmp_path: Path) -> None:
    """R5-13: ssl=False, cert_reqs='CERT_NONE', session.verify=False, check_hostname=False, and HSTS max-age=1 halt AP-13."""
    good_tf = 'resource "aws_lb_listener" "h" {\n  protocol = "HTTPS"\n  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"\n}\n'
    for idx, py in enumerate(
        (
            "async def f(s):\n    return await s.get('https://x', ssl=False)\n",
            "import urllib3\np = urllib3.PoolManager(cert_reqs='CERT_NONE')\n",
            "import requests\ns = requests.Session()\ns.verify = False\n",
            "import ssl\nctx = ssl.create_default_context()\nctx.check_hostname = False\n",
        )
    ):
        _, by_id = _scan_and_match(tmp_path, f"r5_13_{idx}", {"main.tf": good_tf, "app/c.py": py})
        assert by_id["AP-13"].status == "ANDON_STOP"

    _, by_hsts = _scan_and_match(
        tmp_path,
        "r5_13_hsts1",
        {"app/h.py": 'def mw(resp):\n    resp.headers["Strict-Transport-Security"] = "max-age=1"\n'},
    )
    assert by_hsts["AP-13"].status == "ANDON_STOP"


def test_r5_14_mcp_ts_tools_array_and_py_annotation_helper(tmp_path: Path) -> None:
    """R5-14: TS `tools: TOOLS` variable array is expanded; Python single-return ToolAnnotations helper resolves."""
    ts = (
        'import { ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";\n'
        'const TOOLS = [\n'
        '  { name: "t1", inputSchema: { type: "object" }, annotations: { readOnlyHint: true } },\n'
        '  { name: "t2" },\n'
        '];\n'
        'server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: TOOLS }));\n'
    )
    _, by_ts = _scan_and_match(tmp_path, "r5_14_ts", {"src/i.ts": ts})
    assert by_ts["AP-07"].status == "ANDON_STOP"
    assert by_ts["AP-08"].status == "ANDON_STOP"

    py = (
        "from mcp.types import Tool, ToolAnnotations\n"
        "def writes(title: str) -> ToolAnnotations:\n"
        "    return ToolAnnotations(title=title, readOnlyHint=False, destructiveHint=True)\n"
        't = Tool(name="del", inputSchema={"type": "object", "properties": {"id": {"type": "string"}}}, annotations=writes("Delete"))\n'
    )
    _, by_py = _scan_and_match(tmp_path, "r5_14_py", {"app/t.py": py})
    assert by_py["AP-08"].status == "PATTERN_FOUND"


def test_r5_15_jwt_positional_options_and_kwargs_splat(tmp_path: Path) -> None:
    """R5-15: Positional `options` and `**kwargs` splat on jwt.decode halt AP-21."""
    _, b1 = _scan_and_match(
        tmp_path,
        "r5_15_pos",
        {"app/a.py": "import jwt\ndef f(t, k): return jwt.decode(t, k, ['HS256'], {'verify_signature': False})\n"},
    )
    assert b1["AP-21"].status == "ANDON_STOP"
    _, b2 = _scan_and_match(
        tmp_path,
        "r5_15_splat",
        {"app/a.py": "import jwt\nOPTS = {'options': {'verify_signature': False}}\ndef f(t, k): return jwt.decode(t, k, algorithms=['HS256'], **OPTS)\n"},
    )
    assert b2["AP-21"].status == "ANDON_STOP"


def test_r5_16_commercial_llm_multiline_js_and_init_chat_model(tmp_path: Path) -> None:
    """R5-16: Multiline JS commercial import and LangChain init_chat_model halt AP-02."""
    ent = "import boto3\nc = boto3.client('bedrock-runtime')\n"
    _, b1 = _scan_and_match(
        tmp_path,
        "r5_16_js",
        {"app/ent.py": ent, "src/m.ts": "import {\n  ChatOpenAI,\n} from '@langchain/openai';\n"},
    )
    assert b1["AP-02"].status == "ANDON_STOP"
    _, b2 = _scan_and_match(
        tmp_path,
        "r5_16_init",
        {"app/ent.py": ent, "app/m.py": "from langchain.chat_models import init_chat_model\nm = init_chat_model('gpt-4o')\n"},
    )
    assert b2["AP-02"].status == "ANDON_STOP"


def test_r5_17_typed_attribute_and_subscript_secret_assignments(tmp_path: Path) -> None:
    """R5-17: Typed, attribute, and subscript secret assignments halt AP-04 and redact values."""
    env_py = "import os\nk = os.environ['OPENAI_API_KEY']\n"
    val = "SyntheticSecretHex9f86d081884c7d65"
    for label, src in (
        ("typed", f'class Cfg:\n    azure_openai_api_key: str = "{val}"\n'),
        ("attr", f'import openai\nopenai.api_key = "{val}"\n'),
        ("sub", f'app.config["SECRET_KEY"] = "{val}"\n'),
    ):
        scan, by_id = _scan_and_match(tmp_path, f"r5_17_{label}", {"app/e.py": env_py, "app/s.py": src})
        assert by_id["AP-04"].status == "ANDON_STOP"
        assert all(val not in f.redacted_snippet for f in scan.facts)


def test_r5_18_rbac_rejects_unrelated_iam_helper(tmp_path: Path) -> None:
    """R5-18: Unrelated helper `check_role_exists()` outside routes must not match AP-22."""
    py = "def check_role_exists(iam, role_name):\n    return bool(role_name)\ndef setup():\n    check_role_exists(None, 'admin')\n"
    _, by_id = _scan_and_match(tmp_path, "r5_18", {"app/iam.py": py})
    assert by_id["AP-22"].status == "ANDON_STOP"


# --- Part 2 IaC & Docker S-rank (R5-26 .. R5-33) ---


def test_r5_26_dockerfile_buildkit_heredoc_and_unclosed_halt(tmp_path: Path) -> None:
    """R5-26: Filename heredoc delimiter & <<< herestring do not swallow trailing root/latest; unclosed heredoc halts."""
    df1 = "FROM python:3.12.4-slim\nCOPY <<robots.txt /app/robots.txt\nUser-agent: *\nrobots.txt\nFROM nginx:latest\nUSER root\n"
    _, b1 = _scan_and_match(tmp_path, "r5_26_a", {"Dockerfile": df1})
    assert b1["AP-17"].status == "ANDON_STOP" and b1["AP-18"].status == "ANDON_STOP"

    df2 = 'FROM python:3.12.4-slim\nRUN psql <<<"SELECT 1"\nUSER root\n'
    _, b2 = _scan_and_match(tmp_path, "r5_26_b", {"Dockerfile": df2})
    assert b2["AP-17"].status == "ANDON_STOP"

    df3 = "FROM python:3.12.4-slim\nRUN <<EOF\necho hi\nUSER app\n"
    s3, b3 = _scan_and_match(tmp_path, "r5_26_c", {"Dockerfile": df3})
    assert any("dockerfile_parse_incomplete" in f.control_tags for f in s3.facts)
    assert b3["AP-17"].status == "ANDON_STOP" and b3["AP-18"].status == "ANDON_STOP"


def test_r5_27_terraform_indented_heredoc_and_unclosed_halt(tmp_path: Path) -> None:
    """R5-27: Indented EOF in <<EOF does not swallow trailing unencrypted DB; unclosed heredoc emits terraform_parse_incomplete."""
    tf1 = (
        'resource "aws_kms_key" "k" { enable_key_rotation = true }\n'
        'resource "aws_iam_role" "r" {\n  assume_role_policy = <<EOF\n  {}\n  EOF\n}\n'
        'resource "aws_db_instance" "bad" { storage_encrypted = false }\n'
    )
    _, b1 = _scan_and_match(tmp_path, "r5_27_a", {"main.tf": tf1})
    assert b1["AP-11"].status == "ANDON_STOP"

    tf2 = 'resource "aws_kms_key" "k" { enable_key_rotation = true }\nresource "aws_iam_role" "r" {\n  p = <<EOF\n  never closed\n}\n'
    s2, b2 = _scan_and_match(tmp_path, "r5_27_b", {"main.tf": tf2})
    assert any("terraform_parse_incomplete" in f.control_tags for f in s2.facts)
    assert b2["AP-12"].status == "ANDON_STOP"


def test_r5_28_dockerfile_floating_tags_with_embedded_digits_halt(tmp_path: Path) -> None:
    """R5-28: Flavor/channel tags containing digits (uv:python3.12-bookworm-slim, node:lts-alpine3.20) halt AP-18."""
    for idx, img in enumerate(("ghcr.io/astral-sh/uv:python3.12-bookworm-slim", "node:lts-alpine3.20", "nginx:stable-alpine3.20")):
        _, by_id = _scan_and_match(tmp_path, f"r5_28_{idx}", {"Dockerfile": f"FROM {img}\nUSER app\n"})
        assert by_id["AP-18"].status == "ANDON_STOP"


def test_r5_29_s3_pab_scoped_by_directory_and_indexed_ref(tmp_path: Path) -> None:
    """R5-29: Same-named bucket in another directory is not covered by another dir's PAB; account PAB is dir-scoped."""
    pab = (
        'resource "aws_s3_bucket" "this" {}\n'
        'resource "aws_s3_bucket_public_access_block" "this" {\n'
        '  bucket = aws_s3_bucket.this.id\n'
        '  block_public_acls = true\n  block_public_policy = true\n'
        '  ignore_public_acls = true\n  restrict_public_buckets = true\n}\n'
    )
    _, b1 = _scan_and_match(
        tmp_path,
        "r5_29_dir",
        {"infra/modules/logs/main.tf": pab, "infra/modules/public_assets/main.tf": 'resource "aws_s3_bucket" "this" {}\n'},
    )
    assert b1["AP-14"].status == "ANDON_STOP"

    acct_pab = (
        'resource "aws_s3_account_public_access_block" "acct" {\n'
        '  block_public_acls = true\n  block_public_policy = true\n'
        '  ignore_public_acls = true\n  restrict_public_buckets = true\n}\n'
    )
    _, b2 = _scan_and_match(
        tmp_path,
        "r5_29_acct",
        {"infra/accounts/sandbox/main.tf": acct_pab, "infra/accounts/prod/main.tf": 'resource "aws_s3_bucket" "prod" {}\n'},
    )
    assert b2["AP-14"].status == "ANDON_STOP"


def test_r5_30_s3_without_sse_and_efs_ebs_without_encrypted_halt(tmp_path: Path) -> None:
    """R5-30: Second S3 bucket without SSE or EFS/EBS omitting encrypted halts AP-11."""
    tf_s3 = (
        'resource "aws_s3_bucket" "a" {}\n'
        'resource "aws_s3_bucket_server_side_encryption_configuration" "a" {\n'
        '  bucket = aws_s3_bucket.a.id\n'
        '  rule { apply_server_side_encryption_by_default { sse_algorithm = "aws:kms" } }\n}\n'
        'resource "aws_s3_bucket" "b" {}\n'
    )
    _, b1 = _scan_and_match(tmp_path, "r5_30_s3", {"main.tf": tf_s3})
    assert b1["AP-11"].status == "ANDON_STOP"

    tf_ebs = (
        'resource "aws_db_instance" "ok" { storage_encrypted = true }\n'
        'resource "aws_ebs_volume" "vol" { availability_zone = "us-east-1a" }\n'
    )
    _, b2 = _scan_and_match(tmp_path, "r5_30_ebs", {"main.tf": tf_ebs})
    assert b2["AP-11"].status == "ANDON_STOP"


def test_r5_31_alb_omitted_var_and_wide_aligned_plaintext_listener(tmp_path: Path) -> None:
    """R5-31: Omitted protocol, variable protocol, and >32-space terraform-fmt HTTP listener halt AP-13."""
    https_l = 'resource "aws_lb_listener" "https" {\n  protocol = "HTTPS"\n  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"\n}\n'
    for idx, extra in enumerate(
        (
            'resource "aws_lb_listener" "h" {\n  port = 80\n  default_action { type = "forward" }\n}\n',
            'resource "aws_lb_listener" "h" {\n  protocol = var.http_protocol\n  default_action { type = "forward" }\n}\n',
            'resource "aws_lb_listener" "h" {\n  protocol                                        = "HTTP"\n  default_action { type = "forward" }\n}\n',
        )
    ):
        _, by_id = _scan_and_match(tmp_path, f"r5_31_{idx}", {"main.tf": https_l + extra})
        assert by_id["AP-13"].status == "ANDON_STOP"


def test_r5_32_aws_kms_rotation_period_in_days(tmp_path: Path) -> None:
    """R5-32: rotation_period_in_days > 366 halts AP-12; <= 366 matches."""
    _, b_bad = _scan_and_match(
        tmp_path,
        "r5_32_bad",
        {"main.tf": 'resource "aws_kms_key" "k" {\n  enable_key_rotation = true\n  rotation_period_in_days = 2560\n}\n'},
    )
    assert b_bad["AP-12"].status == "ANDON_STOP"
    _, b_ok = _scan_and_match(
        tmp_path,
        "r5_32_ok",
        {"main.tf": 'resource "aws_kms_key" "k" {\n  enable_key_rotation = true\n  rotation_period_in_days = 90\n}\n'},
    )
    assert b_ok["AP-12"].status == "PATTERN_FOUND"


def test_r5_33_conditional_count_true_denominators_and_log_zero(tmp_path: Path) -> None:
    """R5-33: Conditional count annotated, log group 0=never expire, N of M counts, omitted DB backup halts AP-26."""
    tf = (
        'resource "aws_kms_key" "k" {\n  count = var.enable ? 1 : 0\n  enable_key_rotation = true\n}\n'
        'resource "aws_cloudwatch_log_group" "g1" {\n  name = "/a"\n  retention_in_days = 0\n}\n'
        'resource "aws_cloudwatch_log_group" "g2" {\n  name = "/b"\n}\n'
        'resource "aws_cloudwatch_log_group" "g3" {\n  name = "/c"\n}\n'
        'resource "aws_db_instance" "db" {\n  storage_encrypted = true\n}\n'
    )
    _, by_id = _scan_and_match(tmp_path, "r5_33", {"main.tf": tf})
    assert "(conditional: count)" in by_id["AP-12"].answer_draft
    # R7-21: Omitted retention_in_days on g3 halts neutrally; explicit 0 and >=30 alone match
    assert by_id["AP-25"].status == "ANDON_STOP"
    assert "omit `retention_in_days`" in by_id["AP-25"].answer_draft
    assert by_id["AP-26"].status == "ANDON_STOP"


# --- Part 3 S-rank (R5-42 .. R5-47) ---


def test_r5_42_parser_stack_overflow_memory_error_does_not_crash(tmp_path: Path, capsys) -> None:
    """R5-42: 6 KB deeply nested unary operators in Python do not crash CLI with traceback."""
    repo = tmp_path / "r5_42"
    repo.mkdir()
    (repo / "gen.py").write_text("x = " + "-" * 5967 + "1\n", encoding="utf-8")
    (repo / "ok.py").write_text("import os\nk = os.environ['OPENAI_API_KEY']\n", encoding="utf-8")
    out = tmp_path / "out_r5_42"
    assert main(["scan", "--repo", str(repo), "--out", str(out)]) == 0
    assert "Traceback" not in capsys.readouterr().err


def test_r5_43_pathological_inputs_complete_within_5_seconds(tmp_path: Path) -> None:
    """R5-43: Long TS identifiers, single-line 1,000-tool JSON, and 12,000-dep package.json each finish < 5s."""
    cases = (
        ("ts", {"a.ts": ("a" * 19990 + "\n") * 20}),
        (
            "tools",
            {
                "tools.json": json.dumps(
                    {"tools": [{"name": f"tool_{i}", "inputSchema": {"type": "object"}} for i in range(1000)]}
                )
            },
        ),
        (
            "pkg",
            {
                "package.json": json.dumps(
                    {"name": "x", "dependencies": {f"@acme/pkg-{i}": "^1.0.0" for i in range(12000)}}, indent=2
                )
            },
        ),
    )
    for label, files in cases:
        repo = tmp_path / f"r5_43_{label}"
        repo.mkdir()
        for rel, body in files.items():
            (repo / rel).write_text(body, encoding="utf-8")
        t0 = time.monotonic()
        run_scan(repo, None, tmp_path / f"out_43_{label}", offline=True, include_snippets=False)
        assert time.monotonic() - t0 < 5.0, f"R5-43 {label} exceeded 5s"


def test_r5_44_loopback_dsn_and_special_chars_in_password_detected_and_masked(tmp_path: Path) -> None:
    """R5-44: Loopback DSN passwords and passwords with '?' or '#' halt AP-04 and never leak in snippets."""
    p1 = "LoopbackSecret98765"
    p2 = "Special?Mark#Secret9"
    repo = tmp_path / "r5_44"
    repo.mkdir()
    (repo / "db.py").write_text(
        f'import os\n'
        f'U1 = "postgresql://app:{p1}@127.0.0.1:5432/prod"\n'
        f'U2 = "amqp://svc:{p2}@mq.internal:5672/"\n'
        f'K = os.environ["OPENAI_API_KEY"]\n',
        encoding="utf-8",
    )
    out = tmp_path / "out_44"
    run_scan(repo, None, out, offline=True, include_snippets=True)
    raw_j = (out / "scan_facts.json").read_text(encoding="utf-8")
    raw_h = (out / "evidence_room_report.html").read_text(encoding="utf-8")
    assert p1 not in raw_j and p1 not in raw_h
    assert p2 not in raw_j and p2 not in raw_h
    ap04 = next(q for q in json.loads(raw_j)["questionnaire_summary"]["results"] if q["id"] == "AP-04")
    assert ap04["status"] == "ANDON_STOP"


def test_r5_45_compose_list_docker_env_and_misc_formats_masked(tmp_path: Path) -> None:
    """R5-45: docker-compose list form, legacy Docker ENV, XML/libpq/netrc/TF default, and Example-prefixed values never leak."""
    s_comp = "ComposeSecretValue9988776655443322"
    s_dock = "DockerSpaceEnvSecret99887766554433"
    s_ex = "ExamplePrefixedRealVal9988776655"
    s_xml = "XmlPasswordValue99887766554433"
    s_tf = "TfVarDefaultSecret998877665544"
    repo = tmp_path / "r5_45"
    repo.mkdir()
    (repo / "docker-compose.yml").write_text(f"services:\n  web:\n    environment:\n      - SECRET_KEY_BASE={s_comp}\n", encoding="utf-8")
    (repo / "Dockerfile").write_text(f"FROM python:3.12.4-slim\nENV API_TOKEN {s_dock}\nUSER app\n", encoding="utf-8")
    (repo / "app.py").write_text(f'import os\nPASSWORD = "{s_ex}"\nK = os.environ["OPENAI_API_KEY"]\n', encoding="utf-8")
    (repo / "settings.xml").write_text(f"<settings><password>{s_xml}</password><id>AKIA" + "Q7ZP4MX2LK9TR5WE" + "</id></settings>\n", encoding="utf-8")
    (repo / "variables.tf").write_text(f'variable "db_password" {{\n  default = "{s_tf}"\n}}\nresource "aws_db_instance" "d" {{ storage_encrypted = false }}\n', encoding="utf-8")
    out = tmp_path / "out_45"
    run_scan(repo, None, out, offline=True, include_snippets=True)
    raw_j = (out / "scan_facts.json").read_text(encoding="utf-8")
    raw_h = (out / "evidence_room_report.html").read_text(encoding="utf-8")
    for s in (s_comp, s_dock, s_ex, s_xml, s_tf):
        assert s not in raw_j and s not in raw_h


def test_r5_46_provider_key_non_ascii_escape_boundaries_and_pgp_block(tmp_path: Path) -> None:
    """R5-46: Keys adjacent to CJK, digits, '_', or '\\n' and PGP private key blocks halt AP-04 and never leak."""
    ant = "sk-ant-api03-" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
    gh = "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
    ak = "AKIA" + "Q7ZP4MX2LK9TR5WE"
    pgp_line = "MIIPGPSyntheticBodyLine0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ0123"
    repo = tmp_path / "r5_46"
    repo.mkdir()
    (repo / "a.py").write_text(
        f'import os\n'
        f'# \u672c\u756a\u30ad\u30fc{ant}\u3067\u3059\n'
        f'E = "MODEL=claude\\n{ant}"\n'
        f'G = "gh_{gh}"\n'
        f'A = "1{ak}"\n'
        f'P = """-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n{pgp_line}\n-----END PGP PRIVATE KEY BLOCK-----"""\n'
        f'K = os.environ["OPENAI_API_KEY"]\n',
        encoding="utf-8",
    )
    out = tmp_path / "out_46"
    run_scan(repo, None, out, offline=True, include_snippets=True)
    raw_j = (out / "scan_facts.json").read_text(encoding="utf-8")
    raw_h = (out / "evidence_room_report.html").read_text(encoding="utf-8")
    for s in (ant, gh, ak, pgp_line):
        assert s not in raw_j and s not in raw_h
    ap04 = next(q for q in json.loads(raw_j)["questionnaire_summary"]["results"] if q["id"] == "AP-04")
    assert ap04["status"] == "ANDON_STOP"


def test_r5_47_unreadable_directory_halts_ap04(tmp_path: Path) -> None:
    """R5-47: Unreadable directory recorded via os.walk(onerror=...) halts AP-04."""
    if os.name != "posix" or os.getuid() == 0:
        return
    repo = tmp_path / "r5_47"
    (repo / "config").mkdir(parents=True)
    (repo / "app.py").write_text('import os\nk = os.environ["OPENAI_API_KEY"]\n', encoding="utf-8")
    (repo / "config" / "prod.env").write_text("DB_PASSWORD=RealPassword12345\n", encoding="utf-8")
    os.chmod(repo / "config", 0o000)
    try:
        scan = scan_repository(repo)
        by_id = {q.id: q for q in match_questionnaire(load_questions(None), scan, offline=True)}
        assert scan.stats["unreadable_files_count"] >= 1
        assert "config" in scan.stats["unreadable_files"]
        assert by_id["AP-04"].status == "ANDON_STOP"
    finally:
        os.chmod(repo / "config", 0o755)


# --- Round 5 Audit Refinements (R5-54 & R5-55) ---


def test_r5_54_sg_creating_module_halts_ap20(tmp_path: Path) -> None:
    """R5-54: Terraform module referenced via security_group_id or passing ingress/cidr_blocks halts AP-20."""
    tf = (
        'resource "aws_security_group" "efs" {\n'
        '  ingress {\n'
        '    from_port = 2049\n'
        '    to_port = 2049\n'
        '    protocol = "tcp"\n'
        '    security_groups = [module.ecs_service.security_group_id]\n'
        '  }\n'
        '}\n'
        'module "ecs_service" {\n'
        '  source = "git::https://example.invalid/modules/ecs-service?ref=main"\n'
        '  custom_ingress_rules = [{ from_port = 8000, to_port = 8000, cidr_blocks = [module.common.cidr] }]\n'
        '}\n'
    )
    _, by_id = _scan_and_match(tmp_path, "r5_54_halt", {"main.tf": tf})
    assert by_id["AP-20"].status == "ANDON_STOP"
    assert "module" in (by_id["AP-20"].andon_reason or "").lower()
    assert "not evaluated" in (by_id["AP-20"].andon_reason or "").lower()


def test_r5_54_non_sg_vpc_module_still_allows_ap20_pattern_found(tmp_path: Path) -> None:
    """R5-54 control: Plain VPC module with no SG references or ingress args still allows inline SG AP-20 match."""
    tf = (
        'module "vpc" {\n'
        '  source = "terraform-aws-modules/vpc/aws"\n'
        '  cidr   = "10.0.0.0/16"\n'
        '}\n'
        'resource "aws_security_group" "app" {\n'
        '  ingress {\n'
        '    from_port   = 443\n'
        '    to_port     = 443\n'
        '    protocol    = "tcp"\n'
        '    cidr_blocks = ["0.0.0.0/0"]\n'
        '  }\n'
        '}\n'
    )
    _, by_id = _scan_and_match(tmp_path, "r5_54_vpc_ok", {"main.tf": tf})
    assert by_id["AP-20"].status == "PATTERN_FOUND"


def test_r5_55_mcp_empty_input_schema_with_underscore_args_counts_as_declared(tmp_path: Path) -> None:
    """R5-55: TS registerTool with inputSchema: {} and async (_args, ctx) handler counts as declared (no parameters)."""
    ts = (
        'import { McpServer } from "@modelcontextprotocol/server";\n'
        'const config = { inputSchema: {}, annotations: { readOnlyHint: true } };\n'
        'export const reg = (server: McpServer) => {\n'
        '  server.registerTool("get-roots", config, async (_args, ctx) => ({ content: [] }));\n'
        '};\n'
    )
    _, by_id = _scan_and_match(tmp_path, "r5_55_ok", {"src/roots.ts": ts})
    assert by_id["AP-07"].status == "PATTERN_FOUND"


def test_r5_55_mcp_empty_input_schema_with_used_args_halts_with_accurate_reason(tmp_path: Path) -> None:
    """R5-55: TS registerTool with inputSchema: {} and async (args, ctx) halts with empty-schema reason, not 'declare none'."""
    ts = (
        'import { McpServer } from "@modelcontextprotocol/server";\n'
        'const config = { inputSchema: {}, annotations: { readOnlyHint: true } };\n'
        'export const reg = (server: McpServer) => {\n'
        '  server.registerTool("do-work", config, async (args, ctx) => ({ content: [args] }));\n'
        '};\n'
    )
    _, by_id = _scan_and_match(tmp_path, "r5_55_halt", {"src/work.ts": ts})
    assert by_id["AP-07"].status == "ANDON_STOP"
    reason = by_id["AP-07"].andon_reason or ""
    assert "declare an empty inputSchema ({}) while the handler accepts arguments" in reason
    assert "declare none" not in reason
