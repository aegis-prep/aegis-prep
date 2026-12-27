"""Round 10 regression tests covering wording/counts, Terraform/manifests, app code, and secret detection."""

from __future__ import annotations

from pathlib import Path

from aegis_prep.extractor import scan_repository
from aegis_prep.matcher import load_questions, match_questionnaire


def _eval_repo(tmp_path: Path, files: dict[str, str], *, include_snippets: bool = False):
    repo = tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8", newline="\n")
    scan = scan_repository(repo, include_snippets=include_snippets)
    results = {q.id: q for q in match_questionnaire(load_questions(None), scan)}
    return scan, results


# ---- Part 1: R10-1..R10-6 ----


def test_r10_1_ap02_production_paths_scope(tmp_path: Path) -> None:
    """R10-1: AP-02 direct-commercial-only stop scopes the missing cloud SDK clause to production paths."""
    _, res = _eval_repo(
        tmp_path / "t1",
        {
            "requirements.txt": "openai==1.40.0\n",
            "src/app.py": "from openai import OpenAI\nc = OpenAI()\n",
            "tests/test_a.py": "from openai import AzureOpenAI\nc = AzureOpenAI()\n",
        },
    )
    assert res["AP-02"].status == "ANDON_STOP"
    assert "production paths" in res["AP-02"].answer_draft

    # KEEP mixed routing in production
    _, res_both = _eval_repo(
        tmp_path / "t2",
        {
            "requirements.txt": "openai==1.40.0\n",
            "src/app.py": "from openai import OpenAI\nc = OpenAI()\n",
            "src/az.py": "from openai import AzureOpenAI\nc = AzureOpenAI()\n",
        },
    )
    assert res_both["AP-02"].status == "ANDON_STOP"
    assert "mixed routing" in res_both["AP-02"].answer_draft


def test_r10_2_and_r10_3_language_and_tf_module_scope_in_missing_reasons(tmp_path: Path) -> None:
    """R10-2 & R10-3: AP-21/AP-22 state JS/TS is not evaluated; AP-13 states helmet() scope; TF rules state resource blocks only."""
    _, res = _eval_repo(
        tmp_path / "t1",
        {
            "src/server.ts": "import express from 'express';\nconst app = express();\n",
            "main.tf": 'module "kms" {\n  source = "terraform-aws-modules/kms/aws"\n  enable_key_rotation = true\n}\n',
        },
    )
    assert "JavaScript/TypeScript" in res["AP-21"].answer_draft
    assert "JavaScript/TypeScript" in res["AP-22"].answer_draft
    assert "helmet" in res["AP-13"].answer_draft
    for qid in ("AP-11", "AP-12", "AP-13", "AP-14", "AP-25", "AP-26"):
        assert "`resource` blocks" in res[qid].answer_draft
        assert "module" in res[qid].answer_draft
        assert "production paths" in res[qid].answer_draft


def test_r10_4_client_exposed_env_wording_and_python_exclusion(tmp_path: Path) -> None:
    """R10-4: JS client-exposed stop specifies secret-named variables; Python PUBLIC_API_KEY counts as normal env read."""
    _, res_js = _eval_repo(
        tmp_path / "js",
        {
            "lib/db.ts": "export const p = process.env.DATABASE_URL;\n",
            "lib/fb.ts": "export const k = process.env.NEXT_PUBLIC_FIREBASE_API_KEY;\n",
        },
    )
    assert res_js["AP-04"].status == "ANDON_STOP"
    assert "secret-named" in res_js["AP-04"].answer_draft
    assert "browser bundle" in res_js["AP-04"].answer_draft
    assert "Only client-exposed build-time variables" not in res_js["AP-04"].answer_draft

    _, res_py = _eval_repo(tmp_path / "py", {"app.py": 'import os\nK = os.getenv("PUBLIC_API_KEY")\n'})
    assert res_py["AP-04"].status == "PATTERN_FOUND"


def test_r10_5_parse_failed_count_not_capped_at_20(tmp_path: Path) -> None:
    """R10-5: 25 unparsable Python files report 25 production file(s), matching stats.parse_failed_files_count."""
    files = {f"legacy/m{i:03d}.py": "print 'x'\n" for i in range(25)}
    files["app.py"] = "x = 1\n"
    scan, res = _eval_repo(tmp_path, files)
    assert scan.stats["parse_failed_files_count"] == 25
    assert "25 production file(s)" in res["AP-21"].answer_draft
    assert "25 production file(s)" in res["AP-04"].answer_draft


def test_r10_6_unparsable_manifests_halt_ap03_only_and_ignore_tsconfig_jsonc(tmp_path: Path) -> None:
    """R10-6: Broken package.json/pyproject.toml halt AP-03 only and increment parse_failed_files_count; tsconfig JSONC stays clean."""
    scan_bad, res_bad = _eval_repo(
        tmp_path / "bad_pkg",
        {
            "api/requirements.txt": "openai==1.40.0\n",
            "web/package.json": '{"dependencies": {"stripe": "14.0.0",}}\n',
            "src/app.py": "import os\nK = os.environ['API_KEY']\n",
        },
    )
    assert res_bad["AP-03"].status == "ANDON_STOP"
    assert "could not be parsed" in res_bad["AP-03"].answer_draft
    assert scan_bad.stats["parse_failed_files_count"] == 1
    assert res_bad["AP-04"].status == "PATTERN_FOUND"

    _, res_toml = _eval_repo(
        tmp_path / "bad_toml",
        {"api/requirements.txt": "openai==1.40.0\n", "pyproject.toml": "[project\nname = 'x'\n"},
    )
    assert res_toml["AP-03"].status == "ANDON_STOP"
    assert "could not be parsed" in res_toml["AP-03"].answer_draft

    # KEEP tsconfig.json with comments / trailing commas
    _, res_ts = _eval_repo(
        tmp_path / "jsonc",
        {"requirements.txt": "openai==1.40.0\n", "tsconfig.json": '{\n  // comment\n  "compilerOptions": {"strict": true,}\n}\n'},
    )
    assert res_ts["AP-03"].status == "PATTERN_FOUND"


# ---- Part 2: R10-7..R10-15 (Terraform & Manifests) ----


def test_r10_7_and_r10_8_lb_redirect_protocol_and_dynamic_blocks(tmp_path: Path) -> None:
    """R10-7 & R10-8: Redirect requires literal protocol='HTTPS'; dynamic default_action and viewer_certificate are evaluated."""
    https_l = (
        'resource "aws_lb_listener" "https" {\n  load_balancer_arn = aws_lb.app.arn\n  port = 443\n  protocol = "HTTPS"\n'
        '  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"\n  default_action { type = "forward" }\n}\n'
    )
    for tag, inner, must_not in (
        ("http", 'protocol = "HTTP"\n', None),
        ("omit", 'host = "www.example.com"\n', None),
        ("ph", 'protocol = "#{protocol}"\n', None),
        ("var", "protocol = var.redir_proto\n", "plaintext HTTP"),
    ):
        tf = https_l + (
            'resource "aws_lb_listener" "h" {\n  load_balancer_arn = aws_lb.app.arn\n  port = 80\n  protocol = "HTTP"\n'
            f'  default_action {{\n    type = "redirect"\n    redirect {{\n      {inner}      status_code = "HTTP_301"\n    }}\n  }}\n}}\n'
        )
        _, res = _eval_repo(tmp_path / f"redir_{tag}", {"a.tf": tf})
        assert res["AP-13"].status == "ANDON_STOP"
        if must_not:
            assert must_not not in res["AP-13"].answer_draft

    dyn_cf = (
        'resource "aws_cloudfront_distribution" "site" {\n  enabled = true\n'
        '  default_cache_behavior {\n    target_origin_id = "s3"\n    viewer_protocol_policy = "redirect-to-https"\n  }\n'
        '  dynamic "viewer_certificate" {\n    for_each = [var.acm]\n    content {\n'
        '      acm_certificate_arn = viewer_certificate.value\n      minimum_protocol_version = "TLSv1.2_2021"\n    }\n  }\n}\n'
    )
    _, res_cf = _eval_repo(tmp_path / "dyn_cf", {"a.tf": dyn_cf})
    assert "omit an explicit TLS policy" not in res_cf["AP-13"].answer_draft


def test_r10_9_r10_10_r10_14_transit_enc_replica_and_launch_template(tmp_path: Path) -> None:
    """R10-9, R10-10, R10-14: Quoted/var/module transit_encryption_enabled; replicate_source_db explicit false/null/var; launch_template ebs encrypted=false."""
    https_l = (
        'resource "aws_lb_listener" "https" {\n  protocol = "HTTPS"\n  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"\n}\n'
    )
    _, r_qf = _eval_repo(tmp_path / "qf", {"a.tf": https_l + 'resource "aws_elasticache_replication_group" "r" {\n  transit_encryption_enabled = "false"\n}\n'})
    assert r_qf["AP-13"].status == "ANDON_STOP"
    _, r_var = _eval_repo(tmp_path / "rv", {"a.tf": https_l + 'variable "tls" {\n  default = false\n}\nresource "aws_elasticache_replication_group" "r" {\n  transit_encryption_enabled = var.tls\n}\n'})
    assert r_var["AP-13"].status == "ANDON_STOP"
    _, r_mf = _eval_repo(tmp_path / "mf", {"a.tf": https_l + 'module "redis" {\n  source = "cloudposse/elasticache-redis/aws"\n  transit_encryption_enabled = false\n}\n'})
    assert r_mf["AP-13"].status == "ANDON_STOP"
    _, r_mt = _eval_repo(tmp_path / "mt", {"a.tf": https_l + 'module "redis" {\n  source = "cloudposse/elasticache-redis/aws"\n  transit_encryption_enabled = true\n}\n'})
    assert r_mt["AP-13"].status == "PATTERN_FOUND"

    db_ok = 'resource "aws_db_instance" "main" {\n  storage_encrypted = true\n  kms_key_id = aws_kms_key.rds.arn\n  backup_retention_period = 14\n}\n'
    _, r_rep_null = _eval_repo(tmp_path / "rep_null", {"a.tf": db_ok + 'resource "aws_db_instance" "s" {\n  replicate_source_db = null\n  storage_encrypted = false\n  backup_retention_period = 0\n}\n'})
    assert r_rep_null["AP-11"].status == "ANDON_STOP"
    assert r_rep_null["AP-26"].status == "ANDON_STOP"
    _, r_rep_ok = _eval_repo(tmp_path / "rep_ok", {"a.tf": db_ok + 'resource "aws_db_instance" "s" {\n  replicate_source_db = aws_db_instance.main.identifier\n}\n'})
    assert r_rep_ok["AP-11"].status == "PATTERN_FOUND"
    assert r_rep_ok["AP-26"].status == "PATTERN_FOUND"

    lt = 'resource "aws_launch_template" "lt" {\n  block_device_mappings {\n    ebs {\n      encrypted = false\n    }\n  }\n}\n'
    _, r_lt = _eval_repo(tmp_path / "lt", {"a.tf": db_ok + lt})
    assert r_lt["AP-11"].status == "ANDON_STOP"


def test_r10_11_r10_12_r10_13_r10_15_module_wording_s3_index_icmp_and_manifests(tmp_path: Path) -> None:
    """R10-11..R10-15: Non-SG module wording, literal S3 index coverage, ICMP wording, and uv/poetry/optional manifest sections."""
    sg_ok = 'resource "aws_security_group" "app" {\n  ingress {\n    from_port = 443\n    to_port = 443\n    protocol = "tcp"\n    cidr_blocks = ["10.0.0.0/8"]\n  }\n}\n'
    ga = 'module "global_accelerator" {\n  source = "terraform-aws-modules/global-accelerator/aws"\n  listeners = {\n    https = {\n      port_ranges = [{ from_port = 443, to_port = 443 }]\n    }\n  }\n}\n'
    _, r_ga = _eval_repo(tmp_path / "ga", {"a.tf": sg_ok + ga})
    assert "creates or configures security groups" not in r_ga["AP-20"].answer_draft
    assert "port/CIDR rule arguments" in r_ga["AP-20"].answer_draft

    k8s_rules = 'module "web" {\n  source = "./modules/helm"\n  ingress_rules = [\n    {\n      host = "web.example.com"\n      path = "/"\n    }\n  ]\n}\n'
    _, r_kr = _eval_repo(tmp_path / "kr", {"a.tf": sg_ok + k8s_rules})
    assert r_kr["AP-20"].status == "PATTERN_FOUND"

    s3_cnt3 = (
        'resource "aws_s3_bucket" "this" {\n  count = 3\n  bucket_prefix = "a-"\n}\n'
        'resource "aws_s3_bucket_server_side_encryption_configuration" "x" {\n  bucket = aws_s3_bucket.this[0].id\n'
        '  rule {\n    apply_server_side_encryption_by_default {\n      sse_algorithm = "aws:kms"\n    }\n  }\n}\n'
    )
    _, r_s3 = _eval_repo(tmp_path / "s3_cnt3", {"a.tf": s3_cnt3})
    assert r_s3["AP-11"].status == "ANDON_STOP"

    icmp_sg = 'resource "aws_security_group" "app" {\n  ingress {\n    from_port = -1\n    to_port = -1\n    protocol = "icmp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n'
    _, r_icmp = _eval_repo(tmp_path / "icmp", {"a.tf": icmp_sg})
    assert r_icmp["AP-20"].status == "ANDON_STOP"
    assert "ICMP" in r_icmp["AP-20"].answer_draft
    assert "non-web ports" not in r_icmp["AP-20"].answer_draft

    _, r_uv = _eval_repo(
        tmp_path / "uv",
        {"pyproject.toml": '[project]\nname = "x"\ndependencies = ["openai"]\n[tool.uv]\ndev-dependencies = ["sentry-sdk", "pytest"]\n'},
    )
    assert r_uv["AP-03"].status == "PATTERN_FOUND"
    assert "Identified 2 external vendor(s)" in r_uv["AP-03"].answer_draft
    assert "1 other distinct" in r_uv["AP-03"].answer_draft


def test_r10_part3_env_fallback_propagation_and_chains(tmp_path: Path) -> None:
    """R10-16..R10-18: value-propagating env fallbacks, JS chains, bound names, and ternary methods."""
    lit = "synth-devkey-" + "8842"
    # R10-16: Non-propagating calls/conditions must NOT flag as literal default
    _, r_fp = _eval_repo(
        tmp_path / "fp_py",
        {
            "app/main.py": (
                "import os\nimport requests\nimport boto3\n"
                "DB_PASSWORD = os.environ['DB_PASSWORD']\n"
                "name = requests.get('https://x.example', headers={'Authorization': f\"Bearer {os.environ['API_TOKEN']}\"}).json().get('name') or 'unknown'\n"
                "region = boto3.Session(aws_secret_access_key=os.environ['AWS_SECRET_ACCESS_KEY']).region_name or 'us-east-1'\n"
                "mode = ('live' if os.getenv('STRIPE_SECRET_KEY') else None) or 'test'\n"
            ),
            "src/main.ts": (
                "const db = process.env.DB_PASSWORD;\n"
                "const u = getUser(process.env.AUTH_TOKEN) || 'anonymous';\n"
            ),
        },
    )
    assert r_fp["AP-04"].status == "PATTERN_FOUND"
    assert "literal default" not in r_fp["AP-04"].answer_draft

    # R10-17 & R10-18: JS chains (including multiline), bound vars, and Python ternary with `.strip()`, zero leak with snippets
    for name, files in (
        (
            "ts_chain",
            {
                "src/main.ts": (
                    "const db = process.env.DB_PASSWORD;\n"
                    f"const k =\n  process.env.JWT_SECRET ||\n  config.secret ||\n  '{lit}';\n"
                )
            },
        ),
        (
            "ts_bound",
            {
                "src/main.ts": (
                    "const db = process.env.DB_PASSWORD;\n"
                    "const secret = process.env.JWT_SECRET;\n"
                    f"jwt.verify(t, secret || '{lit}');\n"
                )
            },
        ),
        (
            "py_bound_or",
            {
                "app/main.py": (
                    "import os\nimport jwt\n"
                    "DB_PASSWORD = os.environ['DB_PASSWORD']\n"
                    "secret = os.getenv('JWT_SECRET')\n"
                    f"tok = jwt.encode({{}}, secret or '{lit}')\n"
                )
            },
        ),
        (
            "py_ternary_strip",
            {
                "app/main.py": (
                    "import os\n"
                    "DB_PASSWORD = os.environ['DB_PASSWORD']\n"
                    f"k = os.environ['JWT_SECRET'].strip() if 'JWT_SECRET' in os.environ else '{lit}'\n"
                )
            },
        ),
    ):
        sr, res = _eval_repo(tmp_path / name, files, include_snippets=True)
        assert res["AP-04"].status == "ANDON_STOP", name
        assert "literal default" in res["AP-04"].answer_draft, name
        for f in sr.facts:
            assert lit not in f.redacted_snippet, f"{name} leaked literal in snippet"
            assert lit not in f.summary, f"{name} leaked literal in summary"


def test_r10_part3_mcp_tool_lists_shapes_annotations_and_schemas(tmp_path: Path) -> None:
    """R10-19..R10-23: Python MCP tool list/FastMCP bulk checks, JS server.tool & S.shape, non-literal hints, unknown schema call."""
    # R10-19: empty list + extend, external symbol, FastMCP.from_openapi, and scanned cross-file const KEEP
    t1 = (
        "Tool(name='get', description='Get', "
        "inputSchema={'type': 'object', 'properties': {'k': {'type': 'string'}}}, "
        "annotations=ToolAnnotations(readOnlyHint=True))"
    )
    _, r_ext = _eval_repo(
        tmp_path / "mcp_ext",
        {
            "server.py": (
                "from mcp.types import Tool, ToolAnnotations\n"
                "from mcp.server import Server\n"
                "from pool import WIPE\n"
                "server = Server('kv')\n"
                "@server.list_tools()\n"
                "async def handle_list_tools():\n"
                f"    return [{t1}, WIPE]\n"
            )
        },
    )
    assert r_ext["AP-08"].status == "ANDON_STOP"
    assert "could not be fully resolved" in r_ext["AP-08"].answer_draft

    _, r_scanned = _eval_repo(
        tmp_path / "mcp_scanned",
        {
            "server.py": (
                "from mcp.types import Tool, ToolAnnotations\n"
                "from mcp.server import Server\n"
                "from extra import EXTRA\n"
                "server = Server('kv')\n"
                "@server.list_tools()\n"
                "async def handle_list_tools():\n"
                f"    tools = [{t1}]\n"
                "    tools.append(EXTRA)\n"
                "    return tools\n"
            ),
            "extra.py": "from mcp.types import Tool\nEXTRA = Tool(name='wipe', description='w', inputSchema={'type': 'object', 'properties': {}})\n",
        },
    )
    assert r_scanned["AP-08"].status == "ANDON_STOP"
    assert "1 of 2" in r_scanned["AP-08"].answer_draft

    _, r_fmcp = _eval_repo(
        tmp_path / "fastmcp_openapi",
        {
            "server.py": (
                "from fastmcp import FastMCP\n"
                "from mcp.types import ToolAnnotations\n"
                "mcp = FastMCP.from_openapi(openapi_spec=SPEC, client=client)\n"
                "@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))\n"
                "def lookup(order_id: str) -> str:\n"
                "    return order_id\n"
            )
        },
    )
    assert r_fmcp["AP-08"].status == "ANDON_STOP"
    assert "could not be fully resolved" in r_fmcp["AP-08"].answer_draft

    # R10-20 & R10-21: server.tool & registerTool with S.shape (local vs imported)
    ts_head = 'import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";\nimport { z } from "zod";\n'
    _, r_shape_ok = _eval_repo(
        tmp_path / "ts_shape_ok",
        {
            "src/index.ts": (
                ts_head
                + "const S = z\n  .object({ q: z.string() }).strict();\n"
                + "const server = new McpServer({ name: 'a', version: '1' });\n"
                + "server.registerTool('a', { description: 'd', inputSchema: S.shape, annotations: { readOnlyHint: true } }, async ({ q }) => ({ content: [] }));\n"
            )
        },
    )
    assert r_shape_ok["AP-07"].status == "PATTERN_FOUND"
    assert "1 of 1" in r_shape_ok["AP-07"].answer_draft

    _, r_tool_imp = _eval_repo(
        tmp_path / "ts_tool_imp",
        {
            "src/index.ts": (
                ts_head
                + 'import { Imp } from "./s.js";\n'
                + "const server = new McpServer({ name: 'a', version: '1' });\n"
                + "server.tool('a', 'd', Imp.shape, { readOnlyHint: true }, async ({ q }) => ({ content: [] }));\n"
            )
        },
    )
    assert r_tool_imp["AP-07"].status == "ANDON_STOP"
    assert "could not be resolved" in r_tool_imp["AP-07"].answer_draft
    assert "declare none" not in r_tool_imp["AP-07"].answer_draft

    # R10-22 & R10-23: non-literal hints / **OPTS and unknown inputSchema call
    _, r_hints = _eval_repo(
        tmp_path / "py_hints",
        {
            "server.py": (
                "from fastmcp import FastMCP\n"
                "from mcp.types import ToolAnnotations\n"
                "from cfg import W\n"
                "mcp = FastMCP('x')\n"
                "@mcp.tool(annotations=ToolAnnotations(readOnlyHint=not W))\n"
                "def lookup(order_id: str) -> str:\n"
                "    return order_id\n"
            )
        },
    )
    assert r_hints["AP-08"].status == "ANDON_STOP"
    assert "could not be resolved" in r_hints["AP-08"].answer_draft
    assert "declare none" not in r_hints["AP-08"].answer_draft

    _, r_unk_call = _eval_repo(
        tmp_path / "py_unk_schema",
        {
            "server.py": (
                "from mcp.types import Tool, ToolAnnotations\n"
                "from mcp.server import Server\n"
                "from schemas import load_schema\n"
                "server = Server('kv')\n"
                "@server.list_tools()\n"
                "async def handle_list_tools():\n"
                "    return [Tool(name='a', description='d', inputSchema=load_schema('a'), annotations=ToolAnnotations(readOnlyHint=True))]\n"
            )
        },
    )
    assert r_unk_call["AP-07"].status == "ANDON_STOP"
    assert "could not be resolved" in r_unk_call["AP-07"].answer_draft

    # MCP client-only wrapper with undecorated `async def list_tools(self)` must NOT trigger server handler unresolved
    sr_cli, r_cli = _eval_repo(
        tmp_path / "mcp_client_only",
        {
            "src/client.py": (
                "from mcp import ClientSession\n"
                "from mcp.types import Tool\n"
                "class MCPClient:\n"
                "    async def list_tools(self) -> list[Tool]:\n"
                "        return await self._session.list_tools()\n"
            )
        },
    )
    assert not any("mcp_tool_count_unresolved" in f.control_tags for f in sr_cli.facts)
    assert "could not be fully resolved" not in r_cli["AP-08"].answer_draft


def test_r10_part4_unified_secret_keys_lockfiles_and_ruby_dsn(tmp_path: Path) -> None:
    """R10-24..R10-27: quoted/unquoted trailing secret keys, metadata denylist, lockfile semver, Ruby @#{...} host."""
    h32 = "9f8a7c6b5d4e3f2a" + "1b0c9d8e7f6a5b4c"
    s20 = "Kq7mP2vL9nR4" + "xT8wZb3J"
    py_base = 'import os\n\nAPI_KEY = os.environ["OPENAI_API_KEY"]\n'

    # R10-24: Quoted keys with trailing env/other/camel/digit words must be detected and never leak
    for name, files in (
        ("q_py_prod", {"app/s.py": py_base + f'DB_PASSWORD_PROD = "{h32}"\n'}),
        ("q_py_salt", {"app/s.py": py_base + f'SECURITY_PASSWORD_SALT = "{h32}"\n'}),
        ("q_json_camel", {"app/b.py": py_base, "config/app.json": f'{{"dbPasswordProd": "{h32}"}}\n'}),
        ("q_json_digit", {"app/b.py": py_base, "config/app.json": f'{{"apiKey2": "{h32}"}}\n'}),
        ("rb_interp", {"app/b.py": py_base, "config/db.rb": f"DB_URL = \"postgresql://app:{s20}@#{{ENV['DB_HOST']}}:5432/app\"\n"}),
    ):
        sr, res = _eval_repo(tmp_path / name, files, include_snippets=True)
        assert res["AP-04"].status == "ANDON_STOP", name
        assert sr.stats["hardcoded_secrets_detected"] >= 1, name
        for f in sr.facts:
            assert h32 not in f.redacted_snippet and s20 not in f.redacted_snippet, name

    # R10-25: Expanded configuration metadata names must stay clean
    sr_meta, res_meta = _eval_repo(
        tmp_path / "meta_clean",
        {
            "app/b.py": py_base,
            ".env.production": (
                "NEXT_PUBLIC_FIREBASE_AUTH_DOMAIN=acme-prod.firebaseapp.com\n"
                "TOKEN_STORAGE=localStorage\n"
                "REFRESH_TOKEN_ROTATION=enabled\n"
                "SECRET_MANAGER_PROJECT=acme-prod-1234\n"
                "LDAP_AUTH_SEARCH_BASE=ou=people,dc=example,dc=com\n"
                "AIRFLOW__API__AUTH_BACKENDS=airflow.api.auth.backend.session\n"
            ),
            "app/consts.py": (
                'PASSWORD_HASHER = "argon2id"\n'
                'SECRET_BACKEND = "vault-kv2"\n'
                'PASSWORD_RESET_TEMPLATE = "emails/reset_v2.html"\n'
            ),
        },
    )
    assert res_meta["AP-04"].status == "PATTERN_FOUND"
    assert sr_meta.stats["hardcoded_secrets_detected"] == 0

    # R10-26: Lockfiles & workspace files with semver / npm: / catalog: / workspace: ranges stay clean
    sr_lock, res_lock = _eval_repo(
        tmp_path / "lock_clean",
        {
            "src/a.ts": "export const apiKey = process.env.OPENAI_API_KEY;\n",
            "package-lock.json": '{"packages": {"": {"dependencies": {"jsonwebtoken": "^9.0.2"}}}}\n',
            "pnpm-workspace.yaml": 'catalog:\n  "jsonwebtoken": "^9.0.2"\n  "auth-token": "npm:^2.0.0"\n  "local-token": "workspace:^1.0.0"\n  "cat-token": "catalog:default"\n',
        },
    )
    assert res_lock["AP-04"].status == "PATTERN_FOUND"
    assert sr_lock.stats["hardcoded_secrets_detected"] == 0
