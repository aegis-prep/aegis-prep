"""Round 8 regression tests (R8-1 through R8-34)."""
from __future__ import annotations

import json
import time
from pathlib import Path

from aegis_prep.cli import main as cli_main
from aegis_prep.extractor import scan_repository
from aegis_prep.matcher import load_questions, match_questionnaire


def _scan_and_match(tmp_path: Path, name: str, files: dict[str, str]):
    repo = tmp_path / name
    for rel, content in files.items():
        fp = repo / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(content, encoding="utf-8", newline="\n")
    scan = scan_repository(repo)
    evaluated = match_questionnaire(load_questions(None), scan, offline=True)
    return scan, {q.id: q for q in evaluated}


def test_r8_1_and_r8_2_mcp_wording_and_excluded_dir_names_contract(tmp_path: Path) -> None:
    """R8-1: AP-07/AP-08 wording specifies MCP registrations only and disclaims other agent frameworks; R8-2: excluded_dir_names in JSON, count in HTML."""
    # Missing MCP tools (with non-MCP agent tool)
    _, by_none = _scan_and_match(
        tmp_path,
        "r8_1_none",
        {
            "app/tools.py": (
                "from langchain_core.tools import tool\n"
                "@tool\n"
                "def search(q: str) -> str:\n"
                "    return q\n"
            )
        },
    )
    assert by_none["AP-07"].status == "ANDON_STOP"
    assert "No MCP tool registrations with an input schema were detected in production paths." in by_none["AP-07"].answer_draft
    assert "Other agent-tool frameworks" in by_none["AP-07"].answer_draft
    assert "MCP or agent" not in by_none["AP-07"].answer_draft

    # Positive MCP tool registration
    _, by_pos = _scan_and_match(
        tmp_path,
        "r8_1_pos",
        {
            "src/server.ts": (
                'import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";\n'
                'server.registerTool("ping", { inputSchema: { type: "object" }, annotations: { readOnlyHint: true } }, async () => ({}));\n'
            )
        },
    )
    assert by_pos["AP-07"].status == "PATTERN_FOUND"
    assert by_pos["AP-08"].status == "PATTERN_FOUND"
    assert "MCP tool registrations" in by_pos["AP-07"].answer_draft
    assert "Other agent-tool frameworks" in by_pos["AP-07"].answer_draft
    assert "MCP / agent" not in by_pos["AP-07"].answer_draft
    assert "MCP / agent" not in by_pos["AP-08"].answer_draft

    # R8-2: excluded_dir_names in JSON, count in HTML
    repo = tmp_path / "r8_2_excl"
    for rel, body in (
        ("src/app.py", "x = 1\n"),
        ("node_modules/leftpad/index.js", "module.exports = 1;\n"),
        ("dist/b.js", "console.log(1);\n"),
    ):
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8", newline="\n")
    out = tmp_path / "r8_2_out"
    assert cli_main(["scan", "--repo", str(repo), "--out", str(out)]) == 0
    data = json.loads((out / "scan_facts.json").read_text(encoding="utf-8"))
    html = (out / "evidence_room_report.html").read_text(encoding="utf-8")
    assert data["stats"]["excluded_dir_names"] == ["dist", "node_modules"]
    assert "Excluded dirs: 2" in html


def test_r8_4_cloudfront_dynamic_ordered_cache_behavior(tmp_path: Path) -> None:
    """R8-4: dynamic ordered_cache_behavior content blocks are evaluated like static blocks."""
    def _cdn(ordered: str) -> str:
        return (
            'resource "aws_cloudfront_distribution" "cdn" {\n'
            '  enabled = true\n'
            '  default_cache_behavior { viewer_protocol_policy = "redirect-to-https" }\n'
            f'{ordered}\n'
            '  viewer_certificate {\n'
            '    acm_certificate_arn = var.acm_arn\n'
            '    minimum_protocol_version = "TLSv1.2_2021"\n'
            '  }\n'
            '}\n'
        )
    dyn_allow = '  dynamic "ordered_cache_behavior" {\n    for_each = var.p\n    content {\n      viewer_protocol_policy = "allow-all"\n    }\n  }'
    dyn_var = '  dynamic "ordered_cache_behavior" {\n    for_each = var.p\n    content {\n      viewer_protocol_policy = var.pol\n    }\n  }'
    dyn_ok = '  dynamic "ordered_cache_behavior" {\n    for_each = var.p\n    content {\n      viewer_protocol_policy = "redirect-to-https"\n    }\n  }'
    _, b1 = _scan_and_match(tmp_path, "r8_4_allow", {"cdn.tf": _cdn(dyn_allow)})
    assert b1["AP-13"].status == "ANDON_STOP" and "plaintext HTTP" in b1["AP-13"].answer_draft
    _, b2 = _scan_and_match(tmp_path, "r8_4_var", {"cdn.tf": _cdn(dyn_var)})
    assert b2["AP-13"].status == "ANDON_STOP" and "viewer_protocol_policy" in b2["AP-13"].answer_draft and "plaintext HTTP" not in b2["AP-13"].answer_draft
    _, b3 = _scan_and_match(tmp_path, "r8_4_ok", {"cdn.tf": _cdn(dyn_ok)})
    assert b3["AP-13"].status == "PATTERN_FOUND"


def test_r8_5_and_r8_7_module_sg_rule_args_vs_k8s_ingress(tmp_path: Path) -> None:
    """R8-5/R8-7: SG-rule module args halt AP-20, while K8s scalar ingress toggles do not."""
    sg_ok = (
        'resource "aws_security_group" "app" {\n'
        '  name = "app"\n'
        '  ingress {\n'
        '    from_port   = 443\n'
        '    to_port     = 443\n'
        '    protocol    = "tcp"\n'
        '    cidr_blocks = ["10.0.0.0/8"]\n'
        '  }\n'
        '}\n'
    )
    _, b_sg = _scan_and_match(
        tmp_path,
        "r8_5_eks",
        {
            "sg.tf": sg_ok,
            "eks.tf": (
                'module "eks" {\n'
                '  source = "terraform-aws-modules/eks/aws"\n'
                '  node_security_group_additional_rules = { ssh = { from_port = 22 to_port = 22 cidr_blocks = ["0.0.0.0/0"] } }\n'
                '}\n'
            ),
        },
    )
    assert b_sg["AP-20"].status == "ANDON_STOP" and "creates or configures security groups" in b_sg["AP-20"].answer_draft

    _, b_k8s = _scan_and_match(
        tmp_path,
        "r8_7_k8s",
        {
            "sg.tf": sg_ok,
            "apps.tf": (
                'module "grafana" {\n'
                '  source = "./modules/grafana"\n'
                '  ingress_enabled = true\n'
                '  ingress_class_name = "nginx"\n'
                '}\n'
            ),
            "modules/grafana/main.tf": 'variable "ingress_enabled" {\n  type = bool\n}\n',
        },
    )
    assert b_k8s["AP-20"].status == "PATTERN_FOUND"


def test_r8_6_dockerfile_pre_from_arg_not_inherited_in_stage_unless_redeclared(tmp_path: Path) -> None:
    """R8-6: Global ARG before FROM is unresolved in stage USER unless redeclared inside stage."""
    d64 = "a" * 64
    _, b_bad = _scan_and_match(
        tmp_path,
        "r8_6_bad",
        {"Dockerfile": f"ARG APP_USER=app\nFROM python:3.12-slim@sha256:{d64}\nUSER ${{APP_USER}}\n"},
    )
    assert b_bad["AP-17"].status == "ANDON_STOP" and "unresolved or malformed" in b_bad["AP-17"].answer_draft

    _, b_ok = _scan_and_match(
        tmp_path,
        "r8_6_ok",
        {"Dockerfile": f"ARG APP_USER=app\nFROM python:3.12-slim@sha256:{d64}\nARG APP_USER\nUSER ${{APP_USER}}\n"},
    )
    assert b_ok["AP-17"].status == "PATTERN_FOUND" and "USER app" in b_ok["AP-17"].answer_draft


def test_r8_8_r8_9_r8_10_r8_11_iac_fixes_and_perf(tmp_path: Path) -> None:
    """R8-8 GWLB .id, R8-9 linear ENV & SecureTransport values, R8-10 S3 versioning count, R8-11 bare S3 SSE-S3 wording."""
    # R8-8: GWLB referenced via .id is not flagged as plaintext HTTP; ALB via .id without protocol still is
    gwlb_id = (
        'resource "aws_lb" "gw" { load_balancer_type = "gateway" }\n'
        'resource "aws_lb_listener" "l" { load_balancer_arn = aws_lb.gw.id }\n'
    )
    _, b_gw = _scan_and_match(tmp_path, "r8_8_gw", {"gw.tf": gwlb_id})
    assert b_gw["AP-13"].status == "ANDON_STOP" and "plaintext HTTP" not in b_gw["AP-13"].answer_draft

    # R8-9: SecureTransport Deny positive control + linear perf on large ENV / unclosed values=[
    st_tf = (
        'data "aws_iam_policy_document" "p" {\n'
        '  statement {\n'
        '    effect = "Deny"\n'
        '    condition {\n'
        '      test = "Bool"\n'
        '      variable = "aws:SecureTransport"\n'
        '      values = ["false"]\n'
        '    }\n'
        '  }\n'
        '}\n'
        'resource "aws_s3_bucket_policy" "b" {\n'
        '  bucket = "x"\n'
        '  policy = data.aws_iam_policy_document.p.json\n'
        '}\n'
    )
    _, b_st = _scan_and_match(tmp_path, "r8_9_st", {"p.tf": st_tf})
    assert b_st["AP-13"].status == "PATTERN_FOUND"

    t0 = time.monotonic()
    _scan_and_match(
        tmp_path,
        "r8_9_perf",
        {
            "Dockerfile": "FROM python:3.12\nENV A=1 \\\n" + " \\\n".join(["a" * 19990] * 20) + "\nUSER app\n",
            "main.tf": 'data "aws_iam_policy_document" "p" {\n  statement {\n    effect = "Deny"\n    condition {\n      variable = "aws:SecureTransport"\n'
            + "      values = [\n" * 8000
            + "    }\n  }\n}\n",
        },
    )
    assert time.monotonic() - t0 < 15.0

    # R8-10: versioning targeting data source does not report "1 of 1" for an uncovered resource bucket
    s3_ver = (
        'resource "aws_s3_bucket" "assets" { bucket = "acme-assets" }\n'
        'data "aws_s3_bucket" "state" { bucket = "acme-state" }\n'
        'resource "aws_s3_bucket_versioning" "v" {\n'
        '  bucket = data.aws_s3_bucket.state.id\n'
        '  versioning_configuration { status = "Enabled" }\n'
        '}\n'
    )
    _, b_ver = _scan_and_match(tmp_path, "r8_10_ver", {"s3.tf": s3_ver})
    assert b_ver["AP-26"].status == "ANDON_STOP" and "0 of 1" in b_ver["AP-26"].answer_draft and "1 of 1" not in b_ver["AP-26"].answer_draft

    # R8-11: bare S3 bucket notes SSE-S3 default instead of "lack server-side encryption"; EBS keeps existing wording
    _, b_s3 = _scan_and_match(tmp_path, "r8_11_s3", {"s3.tf": 'resource "aws_s3_bucket" "d" { bucket = "x" }\n'})
    assert b_s3["AP-11"].status == "ANDON_STOP" and "SSE-S3" in b_s3["AP-11"].answer_draft and "lack server-side encryption" not in b_s3["AP-11"].answer_draft
    _, b_ebs = _scan_and_match(tmp_path, "r8_11_ebs", {"ebs.tf": 'resource "aws_ebs_volume" "v" { size = 40 }\n'})
    assert b_ebs["AP-11"].status == "ANDON_STOP" and "lack server-side encryption" in b_ebs["AP-11"].answer_draft


def test_r8_12_to_r8_20_and_r8_32_secrets_and_redaction(tmp_path: Path) -> None:
    """R8-12..R8-20 & R8-32: templated DSN hosts, linear DSN perf, printf/semver/fetch/metadata/tech-word/path exemptions, wrap dedup, shell/runtime env fallbacks."""
    py_env = 'import os\nAPI_KEY = os.environ["OPENAI_API_KEY"]\n'
    js_env = "const apiKey = process.env.OPENAI_API_KEY;\n"
    pw = "q7Jm2LxT9vBn4KzR8sWd"

    # R8-12: authority with @ accepts templated hosts (%s, {}, ${process.env["X"]}, {{ .Release.Name }}); docker://...@sha256 stays clean
    repo12 = tmp_path / "r8_12"
    (repo12 / "app").mkdir(parents=True)
    (repo12 / "app" / "db.py").write_text(
        py_env + f'DATABASE_URL = "postgresql://app:{pw}@%s:5432/app" % DB_HOST\n',
        encoding="utf-8",
        newline="\n",
    )
    out12 = tmp_path / "r8_12_out"
    assert cli_main(["scan", "--repo", str(repo12), "--out", str(out12), "--include-snippets"]) == 0
    assert pw not in (out12 / "scan_facts.json").read_text(encoding="utf-8")
    assert pw not in (out12 / "evidence_room_report.html").read_text(encoding="utf-8")
    _, b_dig = _scan_and_match(
        tmp_path,
        "r8_12_digest",
        {"app/db.py": py_env + f'IMG = "docker://alpine:3.19@sha256:{"0123456789abcdef" * 4}"\n'},
    )
    assert b_dig["AP-04"].status == "PATTERN_FOUND"

    # R8-13: O(N) perf on repeated scheme:// + @ line
    t0 = time.monotonic()
    _scan_and_match(tmp_path, "r8_13_perf", {"app/a.py": py_env, "data/n.txt": "\n".join(["a://" * 1500 + "@" * 5000] * 4) + "\n"})
    assert time.monotonic() - t0 < 15.0

    # R8-14, R8-15, R8-16, R8-17, R8-18, R8-32 clean controls
    _, b_clean = _scan_and_match(
        tmp_path,
        "r8_clean_bundle",
        {
            "app/db.py": (
                py_env
                + 'U1 = "postgresql://app:%s@localhost:5432/app" % p\n'
                + 'U2 = "postgresql://app:%(password)s@localhost:5432/app" % d\n'
                + 'H1 = {"secret": "Must be a base64 encoded string", "token": "Enter the 6-digit OAuth2 code"}\n'
            ),
            "src/api.ts": js_env + 'export const me = () => fetch("/api/me", { credentials: "include" });\n',
            "package.json": '{"name": "api", "dependencies": {"jsonwebtoken": "^9.0.2", "csrf-token": "~1.0.0"}}\n',
            "deploy/app.conf": (
                "GF_AUTH_ANONYMOUS_ORG_ROLE=Viewer\n"
                "ENCRYPTION_KEY_ID=alias/app-prod\n"
                "APNS_PRIVATE_KEY_PATH=./certs/AuthKey_2X9R4HXF34.p8\n"
                "DB_PASSWORD=${DB_PASSWORD:-}\n"
            ),
        },
    )
    assert b_clean["AP-04"].status == "PATTERN_FOUND"

    # R8-15 keep: env suffix _PROD still detected; R8-18 keep: >=20-char path segment still detected
    _, b_keep_prod = _scan_and_match(
        tmp_path,
        "r8_15_keep",
        {"app/a.py": py_env, "deploy/app.conf": f"DB_PASSWORD_PROD={pw}\n"},
    )
    assert b_keep_prod["AP-04"].status == "ANDON_STOP"
    _, b_keep_path = _scan_and_match(
        tmp_path,
        "r8_18_keep",
        {"app/a.py": py_env, "deploy/app.conf": f"WEBHOOK_SECRET_URL=https://hooks.example.com/services/{pw}\n"},
    )
    assert b_keep_path["AP-04"].status == "ANDON_STOP"

    # R8-19: wrapped URL assignment counted once
    scan_w, b_w = _scan_and_match(
        tmp_path,
        "r8_19_wrap",
        {"app/db.py": py_env + f'DATABASE_URL = (\n    "postgresql://app:{pw}@db.internal:5432/app"\n)\n'},
    )
    assert b_w["AP-04"].status == "ANDON_STOP"
    assert scan_w.stats["hardcoded_secrets_detected"] == 1

    # R8-20: shell ${VAR:-secret} default + import.meta.env / Deno.env.get / Bun.env / ||= / os.getenv(key=..., default=...)
    for label, files in (
        ("shell_def", {"app/a.py": py_env, "Dockerfile": f"FROM python:3.12.4-slim\nENV DB_PASSWORD=${{DB_PASSWORD:-{pw}}}\nUSER app\n"}),
        ("import_meta", {"src/a.ts": js_env + f'const t = import.meta.env.VITE_API_TOKEN ?? "{pw}";\n'}),
        ("deno", {"src/a.ts": js_env + f'const t = Deno.env.get("JWT_SECRET") ?? "{pw}";\n'}),
        ("bun", {"src/a.ts": js_env + f'const t = Bun.env.JWT_SECRET || "{pw}";\n'}),
        ("or_assign", {"src/a.ts": js_env + f'process.env.JWT_SECRET ||= "{pw}";\n'}),
        ("py_kw", {"app/a.py": py_env + f'JWT_SECRET = os.getenv(key="JWT_SECRET", default="{pw}")\n'}),
    ):
        _, b_fb = _scan_and_match(tmp_path, f"r8_20_{label}", files)
        assert b_fb["AP-04"].status == "ANDON_STOP", label


def test_r8_21_r8_23_r8_24_r8_27_tls_and_middleware_fixes(tmp_path: Path) -> None:
    """R8-21 CERT_NONE inside compared calls, R8-23 Talisman init_app, R8-24 helmet quoted keys, R8-27 aiohttp ssl=False wording."""
    # R8-21: call containing ssl.CERT_NONE inside a comparison must halt; direct comparison stays PATTERN_FOUND
    app_tls = "from fastapi import FastAPI\nfrom fastapi.middleware.httpsredirect import HTTPSRedirectMiddleware\napp = FastAPI()\napp.add_middleware(HTTPSRedirectMiddleware)\n"
    _, b_call = _scan_and_match(
        tmp_path,
        "r8_21_call",
        {
            "app.py": app_tls,
            "client.py": "import ssl, urllib3\ndef ok(url):\n    return urllib3.PoolManager(cert_reqs=ssl.CERT_NONE).request('GET', url).status == 200\n",
        },
    )
    assert b_call["AP-13"].status == "ANDON_STOP" and "certificate verification is disabled" in b_call["AP-13"].answer_draft
    _, b_cmp = _scan_and_match(
        tmp_path,
        "r8_21_cmp",
        {
            "app.py": app_tls,
            "check.py": "import ssl\ndef is_disabled(ctx):\n    return ctx.verify_mode == ssl.CERT_NONE\n",
        },
    )
    assert b_cmp["AP-13"].status == "PATTERN_FOUND"

    # R8-23: Talisman().init_app(app, force_https=False) halts; default init_app stays PATTERN_FOUND
    _, b_t_off = _scan_and_match(
        tmp_path,
        "r8_23_off",
        {
            "app.py": (
                "from flask import Flask\nfrom flask_talisman import Talisman\n"
                "talisman = Talisman()\ndef create_app():\n    app = Flask(__name__)\n"
                "    talisman.init_app(app, force_https=False)\n    return app\n"
            )
        },
    )
    assert b_t_off["AP-13"].status == "ANDON_STOP"
    _, b_t_ok = _scan_and_match(
        tmp_path,
        "r8_23_ok",
        {
            "app.py": (
                "from flask import Flask\nfrom flask_talisman import Talisman\n"
                "talisman = Talisman()\ndef create_app():\n    app = Flask(__name__)\n"
                "    talisman.init_app(app)\n    return app\n"
            )
        },
    )
    assert b_t_ok["AP-13"].status == "PATTERN_FOUND"

    # R8-24: helmet({ "hsts": false }) / helmet({ 'hsts': false }) halts
    _, b_h_q = _scan_and_match(
        tmp_path,
        "r8_24_quoted",
        {"server.js": "const express = require('express');\nconst helmet = require('helmet');\nconst app = express();\napp.use(helmet({ 'hsts': false }));\n"},
    )
    assert b_h_q["AP-13"].status == "ANDON_STOP" and "HTTPS/HSTS" in b_h_q["AP-13"].answer_draft

    # R8-27: aiohttp session.get(..., ssl=False) & TCPConnector(ssl=False) -> cert verification; asyncpg -> transit encryption
    _, b_aio = _scan_and_match(
        tmp_path,
        "r8_27_aio",
        {
            "app.py": app_tls,
            "c.py": "import aiohttp\nasync def f(s):\n    return await s.get('https://example.com', ssl=False)\n",
        },
    )
    assert b_aio["AP-13"].status == "ANDON_STOP"
    assert "certificate verification is disabled" in b_aio["AP-13"].answer_draft
    assert "Transit encryption" not in b_aio["AP-13"].answer_draft
    _, b_pg = _scan_and_match(
        tmp_path,
        "r8_27_pg",
        {
            "app.py": app_tls,
            "db.py": "import asyncpg\nasync def c():\n    return await asyncpg.connect('postgresql://h/d', ssl=False)\n",
        },
    )
    assert b_pg["AP-13"].status == "ANDON_STOP" and "Transit encryption" in b_pg["AP-13"].answer_draft


def test_r8_22_js_regex_literals_and_division_handling(tmp_path: Path) -> None:
    """R8-22: JS regex literals like `/\\/*$/` and `/\"/g` do not blind downstream code; division `a / b / c` is not treated as regex."""
    _, b_tls = _scan_and_match(
        tmp_path,
        "r8_22_regex",
        {
            "src/a.ts": (
                "import express from 'express';\nimport helmet from 'helmet';\nimport https from 'node:https';\n"
                "const app = express(); app.use(helmet());\n"
                "export const trim = (u: string) => u.replace(/\\/*$/, '');\n"
                "export const ratio = (a: number, b: number, c: number) => a / b / c;\n"
                "export const agent = new https.Agent({ rejectUnauthorized: false });\n"
            )
        },
    )
    assert b_tls["AP-13"].status == "ANDON_STOP" and "certificate verification is disabled" in b_tls["AP-13"].answer_draft

    # Division `a / b / c` must not hide downstream code
    _, b_div = _scan_and_match(
        tmp_path,
        "r8_22_div",
        {
            "src/a.ts": (
                "import express from 'express';\nimport helmet from 'helmet';\n"
                "const x = a / b / c;\n"
                "const app = express(); app.use(helmet());\n"
            )
        },
    )
    assert b_div["AP-13"].status == "PATTERN_FOUND"


def test_r8_25_r8_26_r8_28_r8_31_mcp_tool_count_and_client_scope(tmp_path: Path) -> None:
    """R8-25 unresolved list mutations, R8-26 braceless loops/arrows, R8-28 client passthrough ignored, R8-31 addTool(ident)."""
    # R8-25 Python *EXTRA_TOOLS
    _, b_py = _scan_and_match(
        tmp_path,
        "r8_25_py",
        {
            "server.py": (
                "from mcp.server import Server\nimport mcp.types as types\nserver = Server('x')\n"
                "@server.list_tools()\nasync def list_tools():\n"
                "    return [types.Tool(name='a', inputSchema={'type':'object'}, annotations=types.ToolAnnotations(readOnlyHint=True)), *EXTRA]\n"
            )
        },
    )
    assert b_py["AP-08"].status == "ANDON_STOP" and "could not be fully resolved" in b_py["AP-08"].answer_draft

    # R8-25 TS .push mutation
    _, b_ts = _scan_and_match(
        tmp_path,
        "r8_25_ts",
        {
            "src/index.ts": (
                "import { Server } from '@modelcontextprotocol/sdk/server/index.js';\n"
                "import { ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';\n"
                "const tools = [{ name: 'a', inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } }];\n"
                "tools.push({ name: 'b', inputSchema: { type: 'object' } });\n"
                "server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools }));\n"
            )
        },
    )
    assert b_ts["AP-08"].status == "ANDON_STOP" and "could not be fully resolved" in b_ts["AP-08"].answer_draft

    # R8-26 braceless forEach arrow
    _, b_loop = _scan_and_match(
        tmp_path,
        "r8_26_loop",
        {
            "src/index.ts": (
                "import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';\n"
                "items.forEach(s => server.registerTool(s.name, { inputSchema: { type: 'object' }, annotations: { readOnlyHint: true } }, s.fn));\n"
            )
        },
    )
    assert b_loop["AP-07"].status == "ANDON_STOP" and "could not be fully resolved" in b_loop["AP-07"].answer_draft

    # R8-28 client-only passthrough must not count as MCP server tools
    _, b_cli = _scan_and_match(
        tmp_path,
        "r8_28_cli",
        {
            "src/client.ts": (
                "import { Client } from '@modelcontextprotocol/sdk/client/index.js';\n"
                "const client = new Client({ name: 'c', version: '1' });\n"
                "export async function desc() { const r = await client.listTools(); return r.tools.map((t) => ({ name: t.name, inputSchema: t.inputSchema })); }\n"
            )
        },
    )
    assert b_cli["AP-07"].status == "ANDON_STOP" and "No MCP" in b_cli["AP-07"].answer_draft

    # R8-31 addTool(ident) halts as unresolved, not "declare none"
    _, b_add = _scan_and_match(
        tmp_path,
        "r8_31_add",
        {
            "src/index.ts": (
                "import { FastMCP } from 'fastmcp';\nconst server = new FastMCP({ name: 'x', version: '1' });\n"
                "const t = { name: 'a', parameters: { type: 'object' } };\nserver.addTool(t);\n"
            )
        },
    )
    assert b_add["AP-07"].status == "ANDON_STOP"
    assert "could not be fully resolved" in b_add["AP-07"].answer_draft
    assert "declare none" not in b_add["AP-07"].answer_draft


def test_r8_29_r8_30_r8_33_r8_34_env_scope_llm_endpoints_and_js_perf(tmp_path: Path) -> None:
    """R8-29 scoped env vars, R8-30 ai model string scope, R8-33 enterprise endpoints, R8-34 O(log N) JS line lookup."""
    # R8-29: param with same name in another function does not trigger env fallback
    _, b_sc = _scan_and_match(
        tmp_path,
        "r8_29_scope",
        {
            "app.py": (
                "import os\ndef load():\n    token = os.getenv('API_TOKEN')\n    return token\n"
                "def label(token):\n    return token if token else 'anonymous'\n"
            )
        },
    )
    assert b_sc["AP-04"].status == "PATTERN_FOUND"

    # R8-30: unrelated `model: 'gpt-4o'` in logger when using `@ai-sdk/azure` + `ai` stays PATTERN_FOUND
    _, b_ai = _scan_and_match(
        tmp_path,
        "r8_30_ai",
        {
            "src/a.ts": (
                "import { azure } from '@ai-sdk/azure';\nimport { generateText } from 'ai';\n"
                "export async function run(p: string) {\n"
                "  console.log({ event: 'call', model: 'gpt-4o' });\n"
                "  return generateText({ model: azure('gpt-4o'), prompt: p });\n}\n"
            )
        },
    )
    assert b_ai["AP-02"].status == "PATTERN_FOUND"

    # R8-33: Azure base_url, JS @anthropic-ai/bedrock-sdk, LangChain init_chat_model(model_provider='bedrock_converse')
    _, b_az = _scan_and_match(
        tmp_path,
        "r8_33_az",
        {"app.py": "from openai import OpenAI\nc = OpenAI(base_url='https://myres.openai.azure.com/openai/v1/')\n"},
    )
    assert b_az["AP-02"].status == "PATTERN_FOUND" and "Azure OpenAI" in b_az["AP-02"].answer_draft

    _, b_jsbr = _scan_and_match(
        tmp_path,
        "r8_33_jsbr",
        {"src/a.ts": "import { AnthropicBedrock } from '@anthropic-ai/bedrock-sdk';\nexport const c = new AnthropicBedrock({});\n"},
    )
    assert b_jsbr["AP-02"].status == "PATTERN_FOUND" and "Bedrock" in b_jsbr["AP-02"].answer_draft

    _, b_icm = _scan_and_match(
        tmp_path,
        "r8_33_icm",
        {"app.py": "from langchain.chat_models import init_chat_model\nllm = init_chat_model('claude', model_provider='bedrock_converse')\n"},
    )
    assert b_icm["AP-02"].status == "PATTERN_FOUND" and "Bedrock" in b_icm["AP-02"].answer_draft

    # R8-34 & R8-35: O(log N) JS line lookups preserve exact first/last line numbers without flaky tight timing on slow CI/Windows
    big_js = "import https from 'node:https';\n" + "".join(f"const a{i} = new https.Agent({{ rejectUnauthorized: false }});\n" for i in range(6000))
    t0 = time.monotonic()
    scan_perf, b_perf = _scan_and_match(tmp_path, "r8_34_perf", {"src/a.ts": big_js})
    assert time.monotonic() - t0 < 30.0
    assert b_perf["AP-13"].status == "ANDON_STOP"
    tls_lines = sorted(f.line_start for f in scan_perf.facts if "tls_verification_disabled" in f.control_tags)
    assert len(tls_lines) == 6000
    assert tls_lines[0] == 2 and tls_lines[-1] == 6001
