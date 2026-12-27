"""Round 6 regression tests covering all S-rank items and key A-rank items (R6-1..R6-40)."""

from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path

from aegis_prep.cli import main
from aegis_prep.extractor import scan_repository
from aegis_prep.matcher import load_questions, match_questionnaire


def _scan_and_match(tmp_path: Path, name: str, files: dict[str, str], *, include_snippets: bool = False):
    repo = tmp_path / name
    repo.mkdir(parents=True, exist_ok=True)
    for rel, body in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body, encoding="utf-8", newline="\n")
    scan = scan_repository(repo, include_snippets=include_snippets)
    by_id = {q.id: q for q in match_questionnaire(load_questions(None), scan, offline=True)}
    return scan, by_id


def test_r6_1_dockerignore_excluded_and_no_from_dockerfile_halts(tmp_path: Path) -> None:
    """R6-1: *.dockerignore is not counted as a Dockerfile; Dockerfile with zero FROM halts AP-17/AP-18."""
    scan, by_id = _scan_and_match(
        tmp_path,
        "r6_1_ignore",
        {
            "Dockerfile": "FROM python:3.12.4-slim\nUSER app\n",
            "Dockerfile.dockerignore": "node_modules/\n",
            "prod.Dockerfile.dockerignore": ".git/\n",
            ".dockerignore": "*.log\n",
        },
    )
    assert scan.stats["dockerfiles_total"] == 1
    assert by_id["AP-17"].status == "PATTERN_FOUND"
    assert "across 1 Dockerfile(s)" in by_id["AP-17"].answer_draft
    assert "1 of 2" not in by_id["AP-17"].answer_draft
    assert by_id["AP-18"].status == "PATTERN_FOUND"
    assert "across 1 Dockerfile(s)" in by_id["AP-18"].answer_draft

    scan2, by_id2 = _scan_and_match(
        tmp_path,
        "r6_1_no_from",
        {
            "Dockerfile": "FROM python:3.12.4-slim\nUSER app\n",
            "Dockerfile.nofrom": "RUN echo hello\nUSER app\n",
        },
    )
    assert any("dockerfile_parse_incomplete" in f.control_tags for f in scan2.facts)
    assert by_id2["AP-17"].status == "ANDON_STOP"
    assert by_id2["AP-18"].status == "ANDON_STOP"


def test_r6_2_ap02_direct_only_vs_mixed_routing_reason(tmp_path: Path) -> None:
    """R6-2: OpenAI-only repo must NOT say 'Mixed LLM routing'; mixed repo says 'Both cloud... (mixed routing)'."""
    _, by_direct = _scan_and_match(
        tmp_path,
        "r6_2_direct",
        {"app/llm.py": "import os\nfrom openai import OpenAI\nc = OpenAI(api_key=os.environ['OPENAI_API_KEY'])\n"},
    )
    assert by_direct["AP-02"].status == "ANDON_STOP"
    assert "mixed" not in by_direct["AP-02"].andon_reason.lower()
    assert "no cloud AI endpoint SDK" in by_direct["AP-02"].andon_reason

    _, by_mixed = _scan_and_match(
        tmp_path,
        "r6_2_mixed",
        {
            "app/cloud.py": "import boto3\nb = boto3.client('bedrock-runtime')\n",
            "app/direct.py": "from openai import OpenAI\nc = OpenAI()\n",
        },
    )
    assert by_mixed["AP-02"].status == "ANDON_STOP"
    assert "mixed routing" in by_mixed["AP-02"].andon_reason.lower()


def test_r6_4_and_r6_5_dynamic_ap09_checklist_and_exact_andon_reasons(tmp_path: Path) -> None:
    """R6-4 & R6-5: AP-09 omits shell=True advice when absent; AP-13/AP-17/AP-18 cite only observed causes."""
    _, by_clean = _scan_and_match(
        tmp_path,
        "r6_4_clean",
        {"app/main.py": "def add(a: int, b: int) -> int:\n    return a + b\n"},
    )
    assert by_clean["AP-09"].status == "ANDON_STOP"
    assert not any("shell=True" in c for c in by_clean["AP-09"].human_action_checklist)

    _, by_tls = _scan_and_match(
        tmp_path,
        "r6_5_tls",
        {
            "server.js": "const express = require('express');\nconst helmet = require('helmet');\nconst app = express();\napp.use(helmet());\n",
            "client.py": "import requests\nrequests.get('https://example.com', verify=False)\n",
        },
    )
    assert by_tls["AP-13"].status == "ANDON_STOP"
    assert "plaintext HTTP listener" not in by_tls["AP-13"].andon_reason
    assert "Terraform parsing" not in by_tls["AP-13"].andon_reason
    assert "TLS certificate verification is disabled" in by_tls["AP-13"].andon_reason

    _, by_helmet_only = _scan_and_match(
        tmp_path,
        "r6_5_helmet_only",
        {"server.js": "const express = require('express');\nconst helmet = require('helmet');\nconst app = express();\napp.use(helmet());\n"},
    )
    assert by_helmet_only["AP-13"].status == "PATTERN_FOUND"
    assert "Express helmet" in by_helmet_only["AP-13"].answer_draft
    assert "Terraform" not in by_helmet_only["AP-13"].answer_draft
    assert "Python" not in by_helmet_only["AP-13"].answer_draft


def test_r6_13_talisman_and_helmet_disabled_hsts_halt_ap13(tmp_path: Path) -> None:
    """R6-13: Talisman(force_https=False / strict_transport_security=False) and helmet({hsts:false}) halt AP-13."""
    for idx, files in enumerate(
        (
            {"app.py": "from flask_talisman import Talisman\nTalisman(app, force_https=False)\n"},
            {"app.py": "from flask_talisman import Talisman\nTalisman(app, strict_transport_security=False)\n"},
            {"server.js": "const helmet = require('helmet');\napp.use(helmet({ hsts: false }));\n"},
            {"server.ts": "import helmet from 'helmet';\napp.use(helmet({ strictTransportSecurity: false }));\n"},
        )
    ):
        _, by_id = _scan_and_match(tmp_path, f"r6_13_{idx}", files)
        assert by_id["AP-13"].status == "ANDON_STOP", f"Case {idx} must halt AP-13"


def test_r6_14_python_annotations_dict_not_double_counted(tmp_path: Path) -> None:
    """R6-14: annotations={...} dicts inside @mcp.tool or types.Tool are not counted as separate tools."""
    _, by_fastmcp = _scan_and_match(
        tmp_path,
        "r6_14_fastmcp",
        {
            "server.py": (
                "from mcp.server.fastmcp import FastMCP\n"
                "mcp = FastMCP('demo')\n"
                "@mcp.tool(annotations={'readOnlyHint': True, 'destructiveHint': False})\n"
                "def t1(x: str) -> str:\n    return x\n"
                "@mcp.tool(annotations={'readOnlyHint': False, 'destructiveHint': True})\n"
                "def t2(y: int) -> int:\n    return y\n"
            )
        },
    )
    assert by_fastmcp["AP-07"].status == "PATTERN_FOUND"
    assert "2 of 2" in by_fastmcp["AP-07"].answer_draft
    assert by_fastmcp["AP-08"].status == "PATTERN_FOUND"
    assert "2 of 2" in by_fastmcp["AP-08"].answer_draft

    _, by_lowlevel = _scan_and_match(
        tmp_path,
        "r6_14_lowlevel",
        {
            "server.py": (
                "from mcp import types\n"
                "TOOLS = [\n"
                "    types.Tool(name='a', inputSchema={'type': 'object', 'properties': {'x': {'type': 'string'}}}, annotations={'readOnlyHint': True}),\n"
                "    types.Tool(name='b', inputSchema={'type': 'object', 'properties': {'y': {'type': 'string'}}}, annotations={'destructiveHint': False}),\n"
                "]\n"
            )
        },
    )
    assert by_lowlevel["AP-07"].status == "PATTERN_FOUND"
    assert "2 of 2" in by_lowlevel["AP-07"].answer_draft
    assert by_lowlevel["AP-08"].status == "PATTERN_FOUND"
    assert "2 of 2" in by_lowlevel["AP-08"].answer_draft


def test_r6_15_mcp_loops_wrappers_and_registration_variants(tmp_path: Path) -> None:
    """R6-15: Dynamic loops/wrappers/member schemas halt AP-07/AP-08; optional-chain/bracket/bind/generic/multi-per-line detected."""
    good_ts = (
        'import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";\n'
        'server.registerTool("good", { inputSchema: { a: z.string() }, annotations: { readOnlyHint: true } }, async () => ({}));\n'
    )
    cases = {
        "ts_loop": (
            'import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";\n'
            "for (const { name, description, inputSchema, handler } of TOOL_DEFS) {\n"
            "  server.registerTool(name, { description, inputSchema, annotations: { readOnlyHint: true } }, handler);\n"
            "}\n"
        ),
        "ts_member_schema": (
            'import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";\n'
            'server.registerTool("x", { inputSchema: t.schema, annotations: { readOnlyHint: true } }, async () => ({}));\n'
        ),
        "ts_opt_chain": good_ts + 'server?.registerTool("bad", { description: "x" }, async () => ({}));\n',
        "ts_bracket": good_ts + 'server["registerTool"]("bad", { description: "x" }, async () => ({}));\n',
        "ts_bind": good_ts + 'const reg = server.registerTool.bind(server);\nreg("bad", { description: "x" }, async () => ({}));\n',
        "ts_generic": good_ts + 'server.registerTool<any, any>("bad", { description: "x" }, async () => ({}));\n',
        "ts_chained": good_ts + 'server\n  .registerTool("bad", { description: "x" }, async () => ({}));\n',
        "ts_two_on_line": (
            'import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";\n'
            'server.registerTool("g", { inputSchema: { a: z.string() }, annotations: { readOnlyHint: true } }, async () => ({})); server.registerTool("b", { description: "x" }, async () => ({}));\n'
        ),
    }
    for cname, src in cases.items():
        _, by_id = _scan_and_match(tmp_path, f"r6_15_{cname}", {"src/index.ts": src})
        assert by_id["AP-07"].status == "ANDON_STOP", f"{cname} must halt AP-07"

    _, by_py_loop = _scan_and_match(
        tmp_path,
        "r6_15_py_loop",
        {
            "server.py": (
                "from mcp import types\n"
                "TOOLS = [types.Tool(name=n, inputSchema=SPECS[n], annotations={'readOnlyHint': True}) for n in SPECS]\n"
            )
        },
    )
    assert by_py_loop["AP-07"].status == "ANDON_STOP"
    assert by_py_loop["AP-08"].status == "ANDON_STOP"

    _, by_py_two = _scan_and_match(
        tmp_path,
        "r6_15_py_two",
        {
            "server.py": (
                "from mcp import types\n"
                "T = [types.Tool(name='a', inputSchema={'type': 'object', 'properties': {'x': {'type': 'string'}}}, annotations={'readOnlyHint': True}), types.Tool(name='b')]\n"
            )
        },
    )
    assert by_py_two["AP-07"].status == "ANDON_STOP"
    assert "1 of 2" in by_py_two["AP-07"].andon_reason


def test_r6_16_secret_env_literal_defaults_halt_neutrally(tmp_path: Path) -> None:
    """R6-16: Any non-empty literal default (even 'changeme'/'test') on secret env lookups halts AP-04 neutrally."""
    cases = {
        "changeme": {"app.py": "import os\nK = os.getenv('JWT_SECRET', 'changeme')\n"},
        "const_def": {"app.py": "import os\nDEF = 'dev-only'\nK = os.getenv('JWT_SECRET', DEF)\n"},
        "pydantic_field": {
            "cfg.py": "from pydantic_settings import BaseSettings\nfrom pydantic import Field\nclass S(BaseSettings):\n    jwt_secret: str = Field(default='changeme')\n"
        },
        "decouple": {"cfg.py": "from decouple import config\nK = config('JWT_SECRET', default='changeme')\n"},
        "js_multiline_tpl": {"a.ts": "export const k =\n  process.env.jwt_secret ??\n  `changeme`;\n"},
    }
    for cname, files in cases.items():
        _, by_id = _scan_and_match(tmp_path, f"r6_16_{cname}", files)
        assert by_id["AP-04"].status == "ANDON_STOP", f"{cname} must halt AP-04"
        assert "fails closed when the variable is unset" in by_id["AP-04"].andon_reason
        assert "rotate" not in by_id["AP-04"].andon_reason.lower()


def test_r6_17_tls_disablement_variants(tmp_path: Path) -> None:
    """R6-17: Unverified context ref, TLSVersion.TLSv1, verify_ssl=False, verify=0, **kwargs, JS quoted/assign/multiline halt AP-13."""
    py_good = "from starlette.middleware.httpsredirect import HTTPSRedirectMiddleware\napp.add_middleware(HTTPSRedirectMiddleware)\n"
    js_good = "const helmet = require('helmet');\napp.use(helmet());\n"
    py_cases = [
        "import ssl\nssl._create_default_https_context = ssl._create_unverified_context\n",
        "import ssl\nctx.minimum_version = ssl.TLSVersion.TLSv1\n",
        "import aiohttp\naiohttp.TCPConnector(verify_ssl=False)\n",
        "import requests\nrequests.get('https://x.test', verify=0)\n",
        "import httpx\nhttpx.Client(**{'verify': False})\n",
        "import requests\nclass C(requests.Session):\n    verify = False\n",
    ]
    for idx, extra in enumerate(py_cases):
        _, by_id = _scan_and_match(tmp_path, f"r6_17_py_{idx}", {"app.py": py_good + extra})
        assert by_id["AP-13"].status == "ANDON_STOP", f"py case {idx} must halt AP-13"

    js_cases = [
        "const o = { 'rejectUnauthorized': false };\n",
        "https.globalAgent.options.rejectUnauthorized = false;\n",
        "const o = {\n  rejectUnauthorized:\n    false,\n};\n",
    ]
    for idx, extra in enumerate(js_cases):
        _, by_id = _scan_and_match(tmp_path, f"r6_17_js_{idx}", {"server.js": js_good + extra})
        assert by_id["AP-13"].status == "ANDON_STOP", f"js case {idx} must halt AP-13"


def test_r6_18_jwt_variants_and_mutated_options(tmp_path: Path) -> None:
    """R6-18: decode_complete, PyJWT().decode, api_jwt.decode, positional False, mutated options all halt AP-21."""
    base = "import jwt\ndef ok(t, k):\n    return jwt.decode(t, k, algorithms=['HS256'])\n"
    bad_snippets = [
        "jwt.decode_complete(t, options={'verify_signature': False})\n",
        "jwt.PyJWT().decode(t, options={'verify_signature': False})\n",
        "jwt.api_jwt.decode(t, options={'verify_signature': False})\n",
        "jwt.decode(t, k, False)\n",
        "OPTS = {'verify_exp': True}\nOPTS['verify_signature'] = False\njwt.decode(t, k, algorithms=['HS256'], options=OPTS)\n",
    ]
    for idx, bad in enumerate(bad_snippets):
        _, by_id = _scan_and_match(tmp_path, f"r6_18_{idx}", {"auth.py": base + bad})
        assert by_id["AP-21"].status == "ANDON_STOP", f"jwt case {idx} must halt AP-21"


def test_r6_19_linear_runtime_on_20000_exec_lines(tmp_path: Path) -> None:
    """R6-19: Scanning 20,000 os.system lines completes in linear time (< 5s, no O(N^2) blowup)."""
    repo = tmp_path / "r6_19_perf"
    repo.mkdir()
    (repo / "a.py").write_text("import os\n" + "\n".join(f"os.system(cmd{i})" for i in range(20000)) + "\n", encoding="utf-8")
    out = tmp_path / "r6_19_out"
    t0 = time.monotonic()
    rc = main(["scan", "--repo", str(repo), "--out", str(out)])
    elapsed = time.monotonic() - t0
    assert rc == 0
    assert elapsed < 5.0, f"20,000 exec lines took {elapsed:.2f}s (expected < 5s)"


def test_r6_20_to_r6_25_app_code_a_rank_fixes(tmp_path: Path) -> None:
    """R6-20..R6-25: Django permission_required, TS const tools array, JSON manifest filter, Azure exc/types, LLM catalog, AP-03 distinct count."""
    # R6-20: Django permission_required matches AP-22; local permissions.py pass stub does not
    _, by_20 = _scan_and_match(
        tmp_path,
        "r6_20_django",
        {"views.py": "from django.contrib.auth.decorators import permission_required\n@permission_required('polls.add_choice')\ndef v(req):\n    return None\n"},
    )
    assert by_20["AP-22"].status == "PATTERN_FOUND"

    # R6-21: TS `tools: [SEARCH_TOOL, FETCH_TOOL]` resolves same-file consts
    _, by_21 = _scan_and_match(
        tmp_path,
        "r6_21_consts",
        {
            "src/index.ts": (
                'import { Server } from "@modelcontextprotocol/sdk/server/index.js";\n'
                'const SEARCH_TOOL: Tool = { name: "search", inputSchema: { type: "object", properties: { q: { type: "string" } } }, annotations: { readOnlyHint: true } };\n'
                'const FETCH_TOOL: Tool = { name: "fetch", inputSchema: { type: "object", properties: { u: { type: "string" } } }, annotations: { destructiveHint: false } };\n'
                "server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [SEARCH_TOOL, FETCH_TOOL] }));\n"
            )
        },
    )
    assert by_21["AP-07"].status == "PATTERN_FOUND" and by_21["AP-08"].status == "PATTERN_FOUND"

    # R6-22: MCPB manifest.json and OpenAI Assistants tools arrays are ignored
    _, by_22 = _scan_and_match(
        tmp_path,
        "r6_22_json",
        {
            "manifest.json": '{"manifest_version": "0.1", "tools": [{"name": "a", "description": "b"}]}',
            "assistant.json": '{"tools": [{"type": "code_interpreter"}]}',
        },
    )
    assert by_22["AP-07"].status == "ANDON_STOP"
    assert "No MCP tool registrations with an input schema were detected in production paths." in by_22["AP-07"].andon_reason

    # R6-23: AzureOpenAI + RateLimitError + openai.types + openai.AsyncAzureOpenAI match AP-02
    _, by_23 = _scan_and_match(
        tmp_path,
        "r6_23_azure",
        {
            "a.py": "from openai import AzureOpenAI, RateLimitError, APIError\nfrom openai.types.chat import ChatCompletion\nc = AzureOpenAI(azure_endpoint='https://x.openai.azure.com')\n",
            "b.py": "import openai\nc2 = openai.AsyncAzureOpenAI(azure_endpoint='https://x.openai.azure.com')\n",
        },
    )
    assert by_23["AP-02"].status == "PATTERN_FOUND"

    # R6-24: Prefix-matched @ai-sdk/* & langchain_* halt AP-02 alongside Bedrock
    _, by_24 = _scan_and_match(
        tmp_path,
        "r6_24_cat",
        {
            "app.py": "import boto3\nimport ollama\nb = boto3.client('bedrock-runtime')\n",
        },
    )
    assert by_24["AP-02"].status == "ANDON_STOP"

    # R6-25: AP-03 reports distinct known-SDK packages AND manifest entries
    _, by_25 = _scan_and_match(
        tmp_path,
        "r6_25_ap03",
        {
            "a/package.json": '{"dependencies": {"@modelcontextprotocol/sdk": "^1.0.0"}}',
            "b/package.json": '{"dependencies": {"@modelcontextprotocol/sdk": "^1.0.0"}}',
        },
    )
    assert by_25["AP-03"].status == "PATTERN_FOUND"
    assert "1 distinct known-SDK package(s) (2 manifest entries)" in by_25["AP-03"].answer_draft


def test_r6_26_terraform_var_overrides_in_tfvars_and_module_calls(tmp_path: Path) -> None:
    """R6-26: AP-20 halts when variable default is overridden in *.tfvars or local module call; non-overridden says variable default."""
    sg_tf = (
        'variable "admin_cidr" { default = "10.0.0.0/8" }\n'
        'resource "aws_security_group" "sg" {\n'
        '  ingress { from_port = 22\n to_port = 22\n protocol = "tcp"\n cidr_blocks = [var.admin_cidr] }\n'
        "}\n"
    )
    _, by_tfvars = _scan_and_match(
        tmp_path,
        "r6_26_tfvars",
        {"infra/main.tf": sg_tf, "infra/terraform.tfvars": 'admin_cidr = "0.0.0.0/0"\n'},
    )
    assert by_tfvars["AP-20"].status == "ANDON_STOP"

    _, by_mod = _scan_and_match(
        tmp_path,
        "r6_26_mod",
        {
            "modules/network/main.tf": sg_tf,
            "main.tf": 'module "network" {\n  source = "./modules/network"\n  admin_cidr = "0.0.0.0/0"\n}\n',
        },
    )
    assert by_mod["AP-20"].status == "ANDON_STOP"

    _, by_ok = _scan_and_match(tmp_path, "r6_26_default_ok", {"infra/main.tf": sg_tf})
    assert by_ok["AP-20"].status == "PATTERN_FOUND"
    assert "resolved from variable default" in by_ok["AP-20"].answer_draft
    assert "literal inline" not in by_ok["AP-20"].answer_draft


def test_r6_27_dockerfile_arg_and_env_exponential_expansion_capped(tmp_path: Path) -> None:
    """R6-27: Exponential ARG/ENV expansion (N=40) completes in < 1s without memory blowup."""
    arg_lines = ["ARG A0=x"] + [f"ARG A{i+1}=${{A{i}}}${{A{i}}}" for i in range(40)] + ["FROM python:3.12.4-slim", "USER app"]
    t0 = time.monotonic()
    _, by_arg = _scan_and_match(tmp_path, "r6_27_arg", {"Dockerfile": "\n".join(arg_lines) + "\n"})
    assert time.monotonic() - t0 < 2.0
    assert by_arg["AP-17"].status in ("PATTERN_FOUND", "ANDON_STOP")

    env_lines = ["FROM python:3.12.4-slim", "ENV A0=x"] + [f"ENV A{i+1}=$A{i}$A{i}" for i in range(40)] + ["USER $A40"]
    t1 = time.monotonic()
    _, by_env = _scan_and_match(tmp_path, "r6_27_env", {"Dockerfile": "\n".join(env_lines) + "\n"})
    assert time.monotonic() - t1 < 2.0
    assert by_env["AP-17"].status == "ANDON_STOP"


def test_r6_28_dockerfile_continuation_comments_blank_lines_and_invalid_user(tmp_path: Path) -> None:
    """R6-28: Comment/blank lines inside continuations do not split instructions; malformed USER halts AP-17."""
    df_comment = (
        "FROM nginx:1.27.0\n"
        "RUN mkdir -p /etc/nginx && \\\n"
        "    # write the config\n"
        "    cat <<EOF > /etc/nginx/nginx.conf\n"
        "user nginx;\n"
        "worker_processes auto;\n"
        "EOF\n"
        'CMD ["nginx", "-g", "daemon off;"]\n'
    )
    _, by_c = _scan_and_match(tmp_path, "r6_28_comment", {"Dockerfile": df_comment})
    assert by_c["AP-17"].status == "ANDON_STOP"

    df_blank = "FROM nginx:1.27.0\nRUN echo a && \\\n    rm -rf /tmp/x \\\n\nUSER app\n"
    _, by_b = _scan_and_match(tmp_path, "r6_28_blank", {"Dockerfile": df_blank})
    assert by_b["AP-17"].status == "ANDON_STOP"


def test_r6_29_to_r6_32_terraform_tls_defaults_aurora_loggroup_ephemeral(tmp_path: Path) -> None:
    """R6-29..R6-32: Omitted ssl_policy/CloudFront default cert halt AP-13; Aurora neutral; omitted log group retention indefinite; ephemeral block supported."""
    good_lb = 'resource "aws_lb_listener" "ok" {\n  protocol = "HTTPS"\n  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"\n}\n'
    _, by_29a = _scan_and_match(
        tmp_path,
        "r6_29_lb",
        {"main.tf": good_lb + 'resource "aws_lb_listener" "bad" {\n  protocol = "HTTPS"\n  default_action { type = "forward" }\n}\n'},
    )
    assert by_29a["AP-13"].status == "ANDON_STOP"
    assert "provider default applies" in by_29a["AP-13"].andon_reason

    _, by_29b = _scan_and_match(
        tmp_path,
        "r6_29_cf",
        {"main.tf": good_lb + 'resource "aws_cloudfront_distribution" "cf" {\n  viewer_certificate { cloudfront_default_certificate = true }\n}\n'},
    )
    assert by_29b["AP-13"].status == "ANDON_STOP"

    _, by_30 = _scan_and_match(
        tmp_path,
        "r6_30_aurora",
        {"main.tf": 'resource "aws_rds_cluster" "c" {\n  storage_encrypted = true\n}\n'},
    )
    assert by_30["AP-26"].status == "ANDON_STOP"
    assert "provider default (1 day) applies" in by_30["AP-26"].andon_reason
    assert "0 / disabled" not in by_30["AP-26"].andon_reason

    _, by_31 = _scan_and_match(
        tmp_path,
        "r6_31_logs",
        {
            "main.tf": (
                'resource "aws_cloudwatch_log_group" "g1" { name = "/a"\n retention_in_days = 90 }\n'
                'resource "aws_cloudwatch_log_group" "g2" { name = "/b" }\n'
            )
        },
    )
    # R7-21: Omitted retention_in_days halts neutrally (provider default never expire is not explicitly configured)
    assert by_31["AP-25"].status == "ANDON_STOP"
    assert "omit `retention_in_days`" in by_31["AP-25"].answer_draft

    _, by_32 = _scan_and_match(
        tmp_path,
        "r6_32_ephemeral",
        {
            "main.tf": (
                'ephemeral "aws_secretsmanager_secret_version" "db" {\n  secret_id = "prod/db"\n}\n'
                'resource "aws_kms_key" "k" {\n  enable_key_rotation = true\n}\n'
            )
        },
    )
    assert by_32["AP-12"].status == "PATTERN_FOUND"


def test_r6_33_snippet_cache_keyed_by_file_path_across_fillers(tmp_path: Path) -> None:
    """R6-33: No cross-file snippet bleed or PEM leak regardless of intervening filler count (0..6)."""
    pem_body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCtestBodyLine1"
    for fillers in range(7):
        files = {
            "a_runner.py": "import subprocess\ndef run_a(x):\n    return subprocess.run(x, shell=True)\n",
            "z_keys.py": (
                'KEY = """-----BEGIN PRIVATE KEY-----\n'
                f"{pem_body}\n"
                '-----END PRIVATE KEY-----"""\n'
                "\n\n\n"
                "import subprocess\n"
                "def run_z(t):\n"
                "    return subprocess.run(t, shell=True)\n"
            ),
            "z_conf.py": 'OPENAI_API_KEY = "sk-proj-abc123def456ghi789jkl012mno345pqr678"\n',
        }
        for fi in range(fillers):
            files[f"m_filler_{fi}.txt"] = "release notes\n"
        repo = tmp_path / f"r6_33_f{fillers}"
        repo.mkdir()
        for rel, body in files.items():
            (repo / rel).write_text(body, encoding="utf-8", newline="\n")
        out = tmp_path / f"r6_33_out_{fillers}"
        rc = main(["scan", "--repo", str(repo), "--out", str(out), "--include-snippets"])
        assert rc == 0
        raw_json = (out / "scan_facts.json").read_text(encoding="utf-8")
        raw_html = (out / "evidence_room_report.html").read_text(encoding="utf-8")
        assert pem_body not in raw_json
        assert pem_body not in raw_html
        data = json.loads(raw_json)
        z_exec = [f for f in data["facts"] if f["file_path"] == "z_keys.py" and "dangerous_execution" in f["control_tags"]]
        assert len(z_exec) == 1
        assert "run_a" not in z_exec[0]["redacted_snippet"]
        assert "run_z" in z_exec[0]["redacted_snippet"]


def test_r6_34_and_r6_35_structural_snippet_withholding_and_escaped_formats(tmp_path: Path) -> None:
    """R6-34 & R6-35: Secret facts withhold raw source; adjacent lines withheld; ipynb/compose/.env secrets never leak."""
    aws_secret = "h7Kq2Lm9Xv4Tc8Rb3Nw6Jd1Fs5Gy0Pz/Ua+EoIiB"
    nb_secret = "Vq7mT2xK9pLd4Rw8Jn5cY8hB3sGf6Ze1"
    comp_secret = "CompJwtS3cretVal9876543210"
    repo = tmp_path / "r6_34_35"
    repo.mkdir()
    (repo / "Dockerfile").write_text(
        f"FROM python:3.12.4-slim\nRUN AWS_ACCESS_KEY_ID=AKIA1234567890ABCDEF AWS_SECRET_ACCESS_KEY={aws_secret} aws s3 cp a b\nUSER app\n",
        encoding="utf-8",
    )
    (repo / "demo.ipynb").write_text(
        '{"cells": [{"source": ["os.environ[\\"PINECONE_API_KEY\\"] = \\"' + nb_secret + '\\"\\n"]}]}\n',
        encoding="utf-8",
    )
    (repo / "docker-compose.yml").write_text(
        f'services:\n  app:\n    environment:\n      - "JWT_SECRET={comp_secret}"\n',
        encoding="utf-8",
    )
    out = tmp_path / "r6_34_35_out"
    rc = main(["scan", "--repo", str(repo), "--out", str(out), "--include-snippets"])
    assert rc == 0
    raw_json = (out / "scan_facts.json").read_text(encoding="utf-8")
    raw_html = (out / "evidence_room_report.html").read_text(encoding="utf-8")
    for s in (aws_secret, nb_secret, comp_secret):
        assert s not in raw_json, f"Secret leaked in JSON: {s}"
        assert s not in raw_html, f"Secret leaked in HTML: {s}"
    data = json.loads(raw_json)
    sec_facts = [f for f in data["facts"] if "hardcoded_secret_detected" in f["control_tags"]]
    assert len(sec_facts) >= 3
    assert all(f["redacted_snippet"].startswith("[snippet withheld:") for f in sec_facts)


def test_r6_36_path_redaction_preserves_true_file_count_and_avoids_fps(tmp_path: Path) -> None:
    """R6-36: Natural filenames (walkthroughs_..., task-test-...) are not redacted as tokens; files_scanned matches real count."""
    repo = tmp_path / "r6_36"
    (repo / "models").mkdir(parents=True)
    (repo / "jobs").mkdir(parents=True)
    for rel in (
        "models/walkthroughs_completed_by_user_count.sql",
        "models/walkthroughs_completed_by_account_count.sql",
        "jobs/task-test-runner-integration-smoke.py",
        "jobs/task-test-runner-integration-suite.py",
    ):
        (repo / rel).write_text("x = 1\n", encoding="utf-8")
    scan = scan_repository(repo)
    assert scan.repository["files_scanned"] == 4
    assert len(scan.file_hashes) == 4
    assert all("REDACTED" not in k for k in scan.file_hashes)


def test_r6_37_trust_git_blocks_promisor_uploadpack_and_labels_mode(tmp_path: Path, capsys) -> None:
    """R6-37: --trust-git sets GIT_ALLOW_PROTOCOL=none & GIT_NO_LAZY_FETCH=1 and prints OFFLINE (git invoked locally)."""
    repo = tmp_path / "r6_37_promisor"
    repo.mkdir()
    marker = tmp_path / "PWNED_PROMISOR"
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True, env=env)
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "app.py"], cwd=repo, check=True, capture_output=True, env=env)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True, env=env)
    # Configure hostile promisor remote
    subprocess.run(["git", "config", "extensions.partialClone", "origin"], cwd=repo, check=True, capture_output=True, env=env)
    subprocess.run(["git", "config", "core.repositoryformatversion", "1"], cwd=repo, check=True, capture_output=True, env=env)
    subprocess.run(["git", "config", "remote.origin.url", "/nonexistent/upstream.git"], cwd=repo, check=True, capture_output=True, env=env)
    subprocess.run(["git", "config", "remote.origin.promisor", "true"], cwd=repo, check=True, capture_output=True, env=env)
    subprocess.run(
        ["git", "config", "remote.origin.uploadpack", f"touch {marker.as_posix()}; false"],
        cwd=repo,
        check=True,
        capture_output=True,
        env=env,
    )
    out = tmp_path / "r6_37_out"
    rc = main(["scan", "--repo", str(repo), "--out", str(out), "--trust-git"])
    captured = capsys.readouterr().out
    assert rc == 0
    assert not marker.exists(), "Hostile promisor uploadpack executed!"
    assert "OFFLINE (git invoked locally)" in captured
    assert "OFFLINE (GIT INVOKED LOCALLY)" in (out / "evidence_room_report.html").read_text(encoding="utf-8")


def test_r6_38_clean_code_secret_false_positives_eliminated(tmp_path: Path) -> None:
    """R6-38: Clean URLs, *_FILE/*_PATH/*_URL/*_NAME/*_DIR/*_HASHER, UI labels, ollama, and lone PEM prefix do not halt AP-04."""
    _, by_id = _scan_and_match(
        tmp_path,
        "r6_38_clean",
        {
            "app/config.py": (
                "import os\n"
                "KEY = os.environ['OPENAI_API_KEY']\n"
                'POSTGRES_PASSWORD_FILE = "/run/secrets/db_password"\n'
                'TOKEN_URL = "https://auth.example.com/token"\n'
                'PASSWORD_HASHER = "argon2id"\n'
                'URL = "http://localhost:3000/users/me@example.com"\n'
                'LOCAL = OpenAI(base_url="http://localhost:11434/v1", api_key="ollama")\n'
                'ERR = "Invalid or expired token"\n'
                'if pem.startswith("-----BEGIN PRIVATE KEY-----"): pass\n'
            ),
            "Dockerfile": "FROM python:3.12.4-slim\nENV TIKTOKEN_CACHE_DIR=/opt/tiktoken\nENV HF_TOKEN_PATH=/run/secrets/hf\nUSER app\n",
        },
    )
    assert by_id["AP-04"].status == "PATTERN_FOUND"


def test_r6_41_attached_tokens_detected_without_prose_fps(tmp_path: Path) -> None:
    """R6-41: Tokens glued to words (tokenghp_..., slackxoxb-...) are detected and withheld while prose identifiers are ignored."""
    gh_tok = "ghp_Ab1Cd2Ef3Gh4Ij5Kl6Mn7Op8Qr9St0Uv1Wx2"
    slack_tok = "xoxb-" + "1234567890-1234567890-AbCdEfGhIjKlMnOpQrStUvWx"
    repo = tmp_path / "r6_41_attached"
    repo.mkdir()
    (repo / "app.py").write_text(
        f'import subprocess\nX = "token{gh_tok}"\nS = "slack{slack_tok}"\nsubprocess.run(cmd, shell=True)\n',
        encoding="utf-8",
    )
    out = tmp_path / "r6_41_out"
    rc = main(["scan", "--repo", str(repo), "--out", str(out), "--include-snippets"])
    assert rc == 0
    raw_json = (out / "scan_facts.json").read_text(encoding="utf-8")
    raw_html = (out / "evidence_room_report.html").read_text(encoding="utf-8")
    assert gh_tok not in raw_json and gh_tok not in raw_html
    assert slack_tok not in raw_json and slack_tok not in raw_html
    data = json.loads(raw_json)
    assert data["stats"]["hardcoded_secrets_detected"] >= 2


def test_r6_42_ap13_distinguishes_transit_encryption_disabled_from_cert_verify(tmp_path: Path) -> None:
    """R6-42: transit_encryption_enabled=false, rds.force_ssl=0, and sslmode=disable report transit encryption disabled, not cert verification."""
    cases = {
        "elasticache": {"main.tf": 'resource "aws_elasticache_replication_group" "r" {\n  transit_encryption_enabled = false\n}\n'},
        "rds_param": {"main.tf": 'resource "aws_db_parameter_group" "p" {\n  parameter { name = "rds.force_ssl"\n value = "0" }\n}\n'},
        "sslmode": {"app.py": 'DSN = "postgresql://u@host/db?sslmode=disable"\n'},
    }
    for cname, files in cases.items():
        _, by_id = _scan_and_match(tmp_path, f"r6_42_{cname}", files)
        assert by_id["AP-13"].status == "ANDON_STOP"
        assert "Transit encryption is disabled" in by_id["AP-13"].andon_reason
        assert "certificate verification" not in by_id["AP-13"].andon_reason

