"""Round 7 regression tests (R7-1 through R7-11) covering both must-halt and valid-config cases."""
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
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8", newline="\n")
    scan = scan_repository(repo)
    evaluated = match_questionnaire(load_questions(None), scan, offline=True)
    return scan, {q.id: q for q in evaluated}


def test_r7_1_ts_shorthand_typed_and_unresolved_tools_and_py_dict_comp(tmp_path: Path) -> None:
    """R7-1: TS `const tools: Tool[] = [...]; return { tools }` enumerates all tools; unresolved expressions and Python dict comps halt."""
    ts_shorthand_partial = (
        'import { Server } from "@modelcontextprotocol/sdk/server/index.js";\n'
        'import { ListToolsRequestSchema, Tool } from "@modelcontextprotocol/sdk/types.js";\n'
        'const server = new Server({ name: "kv", version: "0.1.0" }, { capabilities: { tools: {} } });\n'
        'server.setRequestHandler(ListToolsRequestSchema, async () => {\n'
        '  const tools: Tool[] = [\n'
        '    { name: "kv_get", inputSchema: { type: "object", properties: { k: { type: "string" } } }, annotations: { readOnlyHint: true } },\n'
        '    { name: "kv_delete", inputSchema: { type: "object", properties: { k: { type: "string" } } } },\n'
        '    { name: "kv_flush", description: "flush" },\n'
        '  ];\n'
        '  return { tools };\n'
        '});\n'
    )
    _, by_sh = _scan_and_match(tmp_path, "r7_1_shorthand_partial", {"src/index.ts": ts_shorthand_partial})
    assert by_sh["AP-07"].status == "ANDON_STOP"
    assert "2 of 3" in by_sh["AP-07"].answer_draft
    assert by_sh["AP-08"].status == "ANDON_STOP"
    assert "1 of 3" in by_sh["AP-08"].answer_draft

    # Valid config (must NOT halt): all tools in shorthand typed const declare schema and annotations
    ts_shorthand_valid = (
        'import { Server } from "@modelcontextprotocol/sdk/server/index.js";\n'
        'import { ListToolsRequestSchema, Tool } from "@modelcontextprotocol/sdk/types.js";\n'
        'const server = new Server({ name: "kv", version: "0.1.0" }, { capabilities: { tools: {} } });\n'
        'server.setRequestHandler(ListToolsRequestSchema, async () => {\n'
        '  const tools: Tool[] = [\n'
        '    { name: "kv_get", inputSchema: { type: "object", properties: { k: { type: "string" } } }, annotations: { readOnlyHint: true } },\n'
        '    { name: "kv_del", inputSchema: { type: "object", properties: { k: { type: "string" } } }, annotations: { destructiveHint: true } },\n'
        '  ];\n'
        '  return { tools };\n'
        '});\n'
    )
    _, by_sh_ok = _scan_and_match(tmp_path, "r7_1_shorthand_valid", {"src/index.ts": ts_shorthand_valid})
    assert by_sh_ok["AP-07"].status == "PATTERN_FOUND"
    assert "2 of 2" in by_sh_ok["AP-07"].answer_draft
    assert by_sh_ok["AP-08"].status == "PATTERN_FOUND"
    assert "2 of 2" in by_sh_ok["AP-08"].answer_draft

    # Unresolved TS expressions must halt
    for label, expr in (
        ("obj_values", "Object.values(TOOLS)"),
        ("fn_call", "getTools()"),
        ("this_member", "this.tools"),
    ):
        ts_unres = (
            'import { Server } from "@modelcontextprotocol/sdk/server/index.js";\n'
            'import { ListToolsRequestSchema, Tool } from "@modelcontextprotocol/sdk/types.js";\n'
            'const TOOLS: Record<string, Tool> = {\n'
            '  a: { name: "a", inputSchema: { type: "object" }, annotations: { readOnlyHint: true } },\n'
            '  b: { name: "b", description: "no schema" },\n'
            '};\n'
            f'server.setRequestHandler(ListToolsRequestSchema, async () => ({{ tools: {expr} }}));\n'
        )
        _, by_u = _scan_and_match(tmp_path, f"r7_1_{label}", {"src/index.ts": ts_unres})
        assert by_u["AP-07"].status == "ANDON_STOP", f"{label} must halt AP-07"
        assert by_u["AP-08"].status == "ANDON_STOP", f"{label} must halt AP-08"

    # Python dict comprehension with unresolved schema variable must halt
    py_comp = 'SPECS = load_specs()\nTOOLS = [{"name": n, "description": d, "inputSchema": s} for n, d, s in SPECS]\n'
    _, by_py = _scan_and_match(tmp_path, "r7_1_py_comp", {"server.py": py_comp})
    assert by_py["AP-07"].status == "ANDON_STOP"
    assert by_py["AP-08"].status == "ANDON_STOP"


def test_r7_2_python_ifexp_presence_check_vs_real_fallback(tmp_path: Path) -> None:
    """R7-2: Presence-check ternary with unrelated literal branches must NOT halt AP-04; real fallback must halt."""
    clean_cases = {
        "gptr_shape": 'import os\ndef pick():\n    return "jev" if os.environ.get("TYPESAFE_API_KEY") else "keyword"\n',
        "provider_pick": 'import os\nPROVIDER = "openai" if os.getenv("OPENAI_API_KEY") else "local"\n',
        "log_msg": 'import os\nMSG = "key set" if os.environ.get("OPENAI_API_KEY") else "key missing"\n',
    }
    for label, code in clean_cases.items():
        _, by_ok = _scan_and_match(tmp_path, f"r7_2_ok_{label}", {"cfg.py": code})
        assert by_ok["AP-04"].status == "PATTERN_FOUND", f"{label} should not trigger fallback"

    halt_cases = {
        "direct_ifexp": 'import os\nKEY = os.getenv("OPENAI_API_KEY") if os.getenv("OPENAI_API_KEY") else "dev-key"\n',
        "in_environ": 'import os\nKEY = os.environ["API_KEY"] if "API_KEY" in os.environ else "dev-key"\n',
        "bound_var": 'import os\nx = os.getenv("API_KEY")\nKEY = x if x else "dev-key"\n',
        "negated": 'import os\nKEY = "dev-key" if not os.getenv("API_KEY") else os.getenv("API_KEY")\n',
    }
    for label, code in halt_cases.items():
        _, by_bad = _scan_and_match(tmp_path, f"r7_2_bad_{label}", {"cfg.py": code})
        assert by_bad["AP-04"].status == "ANDON_STOP", f"{label} must halt AP-04"
        assert "non-empty literal default" in by_bad["AP-04"].answer_draft


def test_r7_3_ap13_stop_reasons_and_no_fp_on_compare_or_dataclass(tmp_path: Path) -> None:
    """R7-3: Distinct stop reasons for legacy TLS / transit disabled / cert verify disabled; comparisons and non-HTTP class fields do not halt."""
    good_tls = (
        "from fastapi import FastAPI\n"
        "from fastapi.middleware.httpsredirect import HTTPSRedirectMiddleware\n"
        "app = FastAPI()\n"
        "app.add_middleware(HTTPSRedirectMiddleware)\n"
    )
    # Must halt with accurate reason
    _, by_leg = _scan_and_match(
        tmp_path, "r7_3_legacy", {"app.py": good_tls, "c.py": "import ssl\nctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n"}
    )
    assert by_leg["AP-13"].status == "ANDON_STOP"
    assert "Legacy TLS protocol version" in by_leg["AP-13"].answer_draft
    assert "certificate verification is disabled" not in by_leg["AP-13"].answer_draft

    _, by_redis = _scan_and_match(
        tmp_path, "r7_3_redis", {"app.py": good_tls, "c.py": "import redis\nr = redis.Redis(host='cache', port=6379, ssl=False)\n"}
    )
    assert by_redis["AP-13"].status == "ANDON_STOP"
    assert "Transit encryption is disabled" in by_redis["AP-13"].answer_draft
    assert "certificate verification is disabled" not in by_redis["AP-13"].answer_draft

    _, by_http_sub = _scan_and_match(
        tmp_path,
        "r7_3_http_sub",
        {"app.py": good_tls, "c.py": "import requests\nclass InsecureSess(requests.Session):\n    verify = False\n"},
    )
    assert by_http_sub["AP-13"].status == "ANDON_STOP"
    assert "TLS certificate verification is disabled" in by_http_sub["AP-13"].answer_draft

    # Must NOT halt (valid/safe configurations)
    safe_cases = {
        "compare_only": "import ssl\ndef is_legacy(ctx):\n    return ctx.minimum_version in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1)\n",
        "reject_cert_none": "import ssl\ndef harden(ctx):\n    if ctx.verify_mode == ssl.CERT_NONE:\n        raise RuntimeError('must verify')\n",
        "dataclass_verify": "from dataclasses import dataclass\n@dataclass\nclass EmailCheck:\n    address: str\n    verify: bool = False\n",
        "plain_opts": "class Opts:\n    verify = False\n",
    }
    for label, code in safe_cases.items():
        _, by_ok = _scan_and_match(tmp_path, f"r7_3_safe_{label}", {"app.py": good_tls, "c.py": code})
        assert by_ok["AP-13"].status == "PATTERN_FOUND", f"{label} must not halt AP-13"


def test_r7_4_ts_mcp_linear_time_on_unclosed_calls_and_arrays(tmp_path: Path) -> None:
    """R7-4: Pathological unclosed `server.tool(` (4400 sites) and `tools: [` (12000 sites) complete in <3s and halt cleanly."""
    imp = 'import { Server } from "@modelcontextprotocol/sdk/server/index.js";\n'

    t0 = time.monotonic()
    _, by_tool = _scan_and_match(tmp_path, "r7_4_tool", {"a.ts": imp + ("server.tool(" * 400 + "\n") * 11})
    elapsed_tool = time.monotonic() - t0
    assert elapsed_tool < 3.0, f"unclosed server.tool( took {elapsed_tool:.2f}s"
    assert by_tool["AP-07"].status == "ANDON_STOP"

    t1 = time.monotonic()
    _, by_arr = _scan_and_match(tmp_path, "r7_4_arr", {"a.ts": imp + "const x = {\n" + "tools: [\n" * 12000 + "};\n"})
    elapsed_arr = time.monotonic() - t1
    assert elapsed_arr < 3.0, f"unclosed tools:[ took {elapsed_arr:.2f}s"
    assert by_arr["AP-07"].status == "ANDON_STOP"


def test_r7_5_python_dict_tool_nested_annotations_single_count(tmp_path: Path) -> None:
    """R7-5: Python dict tool with nested `annotations` dict is counted as 1 of 1, not 1 of 2."""
    py_dict = (
        'TOOLS = [\n'
        '    {\n'
        '        "name": "read_file",\n'
        '        "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}},\n'
        '        "annotations": {"readOnlyHint": True},\n'
        '    },\n'
        ']\n'
    )
    _, by_ok = _scan_and_match(tmp_path, "r7_5_ok", {"server.py": py_dict})
    assert by_ok["AP-07"].status == "PATTERN_FOUND"
    assert "1 of 1" in by_ok["AP-07"].answer_draft
    assert by_ok["AP-08"].status == "PATTERN_FOUND"
    assert "1 of 1" in by_ok["AP-08"].answer_draft

    # Missing annotations on second tool must still halt (1 of 2)
    py_partial = (
        'TOOLS = [\n'
        '    {"name": "a", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": True}},\n'
        '    {"name": "b", "inputSchema": {"type": "object"}},\n'
        ']\n'
    )
    _, by_part = _scan_and_match(tmp_path, "r7_5_partial", {"server.py": py_partial})
    assert by_part["AP-07"].status == "PATTERN_FOUND"
    assert "2 of 2" in by_part["AP-07"].answer_draft
    assert by_part["AP-08"].status == "ANDON_STOP"
    assert "1 of 2" in by_part["AP-08"].answer_draft


def test_r7_6_provider_neutral_ai_and_langchain_packages_not_mixed_routing(tmp_path: Path) -> None:
    """R7-6: Provider-neutral `ai`, `@ai-sdk/react`, and `langchain_community.document_loaders` do not trigger mixed routing."""
    _, by_ai_br = _scan_and_match(
        tmp_path,
        "r7_6_aisdk_bedrock",
        {
            "llm.ts": 'import { bedrock } from "@ai-sdk/amazon-bedrock";\nimport { generateText } from "ai";\nexport const x = { bedrock, generateText };\n',
            "Chat.tsx": 'import { useChat } from "@ai-sdk/react";\nexport const C = () => useChat();\n',
        },
    )
    assert by_ai_br["AP-02"].status == "PATTERN_FOUND"

    _, by_lc_loader = _scan_and_match(
        tmp_path,
        "r7_6_lc_loader",
        {
            "a.py": "from langchain_aws import ChatBedrock\nfrom langchain_community.document_loaders import PyPDFLoader\nllm = ChatBedrock(model_id='m')\n",
        },
    )
    assert by_lc_loader["AP-02"].status == "PATTERN_FOUND"

    # Must still halt when commercial chat_models submodule or provider-specific package is imported alongside enterprise SDK
    _, by_lc_chat = _scan_and_match(
        tmp_path,
        "r7_6_lc_chat_models",
        {
            "a.py": "from langchain_aws import ChatBedrock\nfrom langchain_community.chat_models import ChatOpenAI\nllm = ChatBedrock(model_id='m')\n",
        },
    )
    assert by_lc_chat["AP-02"].status == "ANDON_STOP"

    _, by_oai_compat = _scan_and_match(
        tmp_path,
        "r7_6_aisdk_compat",
        {
            "llm.ts": 'import { bedrock } from "@ai-sdk/amazon-bedrock";\nimport { createOpenAICompatible } from "@ai-sdk/openai-compatible";\nexport const x = { bedrock, createOpenAICompatible };\n',
        },
    )
    assert by_oai_compat["AP-02"].status == "ANDON_STOP"


def test_r7_7_straight_line_non_literal_names_addtool_and_py_add_tool(tmp_path: Path) -> None:
    """R7-7: Straight-line Enum/imported tool names, TS `addTool({...})`, and Python `mcp.add_tool(fn)` resolve cleanly; loops/wrappers still halt."""
    ts_enum = (
        'import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";\n'
        'import { z } from "zod";\n'
        'enum ToolName { ECHO = "echo" }\n'
        'const server = new McpServer({ name: "s", version: "1.0.0" });\n'
        'server.registerTool(ToolName.ECHO, { description: "E", inputSchema: { m: z.string() }, annotations: { readOnlyHint: true } }, async () => ({ content: [] }));\n'
    )
    _, by_en = _scan_and_match(tmp_path, "r7_7_ts_enum", {"src/index.ts": ts_enum})
    assert by_en["AP-07"].status == "PATTERN_FOUND"
    assert by_en["AP-08"].status == "PATTERN_FOUND"

    ts_fastmcp = (
        'import { FastMCP } from "fastmcp";\n'
        'import { z } from "zod";\n'
        'const server = new FastMCP({ name: "s", version: "1.0.0" });\n'
        'server.addTool({ name: "add", parameters: z.object({ a: z.number() }), annotations: { readOnlyHint: true }, execute: async () => "ok" });\n'
    )
    _, by_fm = _scan_and_match(tmp_path, "r7_7_fastmcp_ts", {"src/index.ts": ts_fastmcp})
    assert by_fm["AP-07"].status == "PATTERN_FOUND"
    assert by_fm["AP-08"].status == "PATTERN_FOUND"

    py_add_tool = (
        "from mcp.server.fastmcp import FastMCP\n"
        "from mcp.types import ToolAnnotations\n"
        "mcp = FastMCP('x')\n"
        "def search(query: str, limit: int = 10) -> list[str]:\n"
        "    return []\n"
        "mcp.add_tool(search, annotations=ToolAnnotations(readOnlyHint=True))\n"
    )
    _, by_pat = _scan_and_match(tmp_path, "r7_7_py_add_tool", {"server.py": py_add_tool})
    assert by_pat["AP-07"].status == "PATTERN_FOUND"
    assert by_pat["AP-08"].status == "PATTERN_FOUND"

    # Unresolved imported function in mcp.add_tool must report unresolved (not "declare none")
    py_add_ext = (
        "from mcp.server.fastmcp import FastMCP\n"
        "from ext import remote_fn\n"
        "mcp = FastMCP('x')\n"
        "mcp.add_tool(remote_fn)\n"
    )
    _, by_ext = _scan_and_match(tmp_path, "r7_7_py_add_ext", {"server.py": py_add_ext})
    assert by_ext["AP-07"].status == "ANDON_STOP"
    assert "could not be resolved statically" in by_ext["AP-07"].answer_draft

    # Wrapper function parameter registration must still halt
    ts_wrap = (
        'import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";\n'
        'import { z } from "zod";\n'
        'const server = new McpServer({ name: "s", version: "1.0.0" });\n'
        'function add(name: string, schema: any) {\n'
        '  server.registerTool(name, { description: name, inputSchema: schema, annotations: { readOnlyHint: true } }, async () => ({ content: [] }));\n'
        '}\n'
    )
    _, by_wrap = _scan_and_match(tmp_path, "r7_7_ts_wrap", {"src/index.ts": ts_wrap})
    assert by_wrap["AP-07"].status == "ANDON_STOP"


def test_r7_8_nonprod_sslmode_disable_does_not_block_prod_ap13(tmp_path: Path) -> None:
    """R7-8: `sslmode=disable` under `tests/` does not block production AP-13, while production `sslmode=disable` still blocks."""
    good_tls = (
        "from fastapi import FastAPI\n"
        "from fastapi.middleware.httpsredirect import HTTPSRedirectMiddleware\n"
        "app = FastAPI()\n"
        "app.add_middleware(HTTPSRedirectMiddleware)\n"
    )
    _, by_test = _scan_and_match(
        tmp_path,
        "r7_8_tests",
        {"app.py": good_tls, "tests/conftest.py": "DSN = 'postgresql://u@localhost/db?sslmode=disable'\n"},
    )
    assert by_test["AP-13"].status == "PATTERN_FOUND"

    _, by_prod = _scan_and_match(
        tmp_path,
        "r7_8_prod",
        {"app.py": good_tls, "db.py": "DSN = 'postgresql://u@prod-db/db?sslmode=disable'\n"},
    )
    assert by_prod["AP-13"].status == "ANDON_STOP"
    assert "Transit encryption is disabled" in by_prod["AP-13"].answer_draft


def test_r7_9_pyproject_and_package_json_citations_point_to_dep_sections(tmp_path: Path) -> None:
    """R7-9: AP-03 citations in pyproject.toml and package.json cite dependency lines, never description/keywords."""
    pyproj = (
        '[project]\n'
        'name = "acme-agent"\n'
        'version = "1.0.0"\n'
        'description = "OpenAI powered agent for Stripe billing"\n'
        'keywords = ["openai", "boto3", "llm"]\n'
        'requires-python = ">=3.11"\n'
        'dependencies = [\n'
        '    "httpx>=0.27",\n'
        '    "openai>=1.50",\n'
        '    "boto3>=1.35",\n'
        ']\n'
    )
    scan, by_id = _scan_and_match(tmp_path, "r7_9_pyproj", {"pyproject.toml": pyproj})
    assert by_id["AP-03"].status == "PATTERN_FOUND"
    assert "pyproject.toml:9-10" in by_id["AP-03"].answer_draft
    sub_lines = {s.package: s.line_number for s in scan.subprocessors}
    assert sub_lines["openai"] == 9
    assert sub_lines["boto3"] == 10

    pkg_json = (
        '{\n'
        '  "name": "openai-wrapper",\n'
        '  "description": "wrapper around openai",\n'
        '  "scripts": {\n'
        '    "openai": "echo test"\n'
        '  },\n'
        '  "dependencies": {\n'
        '    "openai": "^4.0.0"\n'
        '  }\n'
        '}\n'
    )
    scan_js, _ = _scan_and_match(tmp_path, "r7_9_pkg", {"package.json": pkg_json})
    assert scan_js.subprocessors[0].line_number == 8


def test_r7_10_helmet_spread_object_resolution(tmp_path: Path) -> None:
    """R7-10: `helmet({ ...opts })` resolves same-file spread with `hsts: false` and halts on unresolved spread; safe spread passes."""
    bad_spread = (
        'const express = require("express");\n'
        'const helmet = require("helmet");\n'
        'const app = express();\n'
        'const opts = { hsts: false };\n'
        'app.use(helmet({ ...opts }));\n'
    )
    _, by_bad = _scan_and_match(tmp_path, "r7_10_bad", {"server.js": bad_spread})
    assert by_bad["AP-13"].status == "ANDON_STOP"

    unres_spread = (
        'const express = require("express");\n'
        'const helmet = require("helmet");\n'
        'const { extOpts } = require("./opts");\n'
        'const app = express();\n'
        'app.use(helmet({ ...extOpts }));\n'
    )
    _, by_unres = _scan_and_match(tmp_path, "r7_10_unres", {"server.js": unres_spread})
    assert by_unres["AP-13"].status == "ANDON_STOP"

    safe_spread = (
        'const express = require("express");\n'
        'const helmet = require("helmet");\n'
        'const app = express();\n'
        'const opts = { contentSecurityPolicy: false };\n'
        'app.use(helmet({ ...opts }));\n'
    )
    _, by_ok = _scan_and_match(tmp_path, "r7_10_safe", {"server.js": safe_spread})
    assert by_ok["AP-13"].status == "PATTERN_FOUND"


def test_r7_11_distinct_sdk_count_in_kpi_heading_cli_and_json(tmp_path: Path, capsys) -> None:
    """R7-11: HTML KPI tile, table summary, CLI stdout, and JSON stats expose distinct known-SDK package count alongside manifest entries."""
    repo = tmp_path / "r7_11_repo"
    for rel in ("requirements.txt", "services/a/requirements.txt", "services/b/requirements.txt"):
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("openai==1.40.0\n", encoding="utf-8", newline="\n")
    out_dir = tmp_path / "r7_11_out"

    rc = cli_main(["scan", "--repo", str(repo), "--out", str(out_dir)])
    assert rc == 0
    captured = capsys.readouterr()
    assert "1 distinct known-SDK package(s) (3 manifest entries)" in captured.out

    facts_data = json.loads((out_dir / "scan_facts.json").read_text(encoding="utf-8"))
    assert facts_data["stats"]["subprocessors_count"] == 3
    assert facts_data["stats"]["distinct_sdk_packages_count"] == 1

    html_text = (out_dir / "evidence_room_report.html").read_text(encoding="utf-8")
    assert '<div class="kpi-num">1</div>\n            <div class="kpi-lbl">Detected third-party SDKs</div>' in html_text
    assert "Detected third-party SDKs (1 distinct known-SDK package(s); 3 manifest entries)" in html_text


def test_r7_13_tfvars_with_maps_and_malformed_tfvars_halt(tmp_path: Path) -> None:
    """R7-13: *.tfvars with map blocks (`tags = {...}`) before/after overrides still invalidates var defaults; malformed tfvars halts."""
    main_tf = (
        'variable "allowed_cidrs" {\n  type = list(string)\n  default = ["10.0.0.0/8"]\n}\n'
        'resource "aws_security_group" "db" {\n  name = "db"\n'
        '  ingress {\n    from_port = 5432\n    to_port = 5432\n    protocol = "tcp"\n    cidr_blocks = var.allowed_cidrs\n  }\n}\n'
    )
    # Valid control (no tfvars): passes
    _, by_ok = _scan_and_match(tmp_path, "r7_13_ctrl", {"main.tf": main_tf})
    assert by_ok["AP-20"].status == "PATTERN_FOUND"

    # Map before / map after / malformed tfvars / malformed tfvars.json: all halt
    for label, extra_files in (
        ("map_before", {"terraform.tfvars": 'tags = {\n  Env = "prod"\n}\nallowed_cidrs = ["0.0.0.0/0"]\n'}),
        ("map_after", {"terraform.tfvars": 'allowed_cidrs = ["0.0.0.0/0"]\ntags = {\n  Env = "prod"\n}\n'}),
        ("malformed_tfvars", {"terraform.tfvars": 'tags = {\n  Env = "prod"\n'}),
        ("malformed_json", {"terraform.tfvars.json": "{not valid json"}),
    ):
        files = {"main.tf": main_tf}
        files.update(extra_files)
        _, by_bad = _scan_and_match(tmp_path, f"r7_13_{label}", files)
        assert by_bad["AP-20"].status == "ANDON_STOP", f"{label} must halt AP-20"


def test_r7_14_multidir_identical_tf_addresses_counted_accurately(tmp_path: Path) -> None:
    """R7-14: Identical resource addresses across multiple directories count distinctly (never '1 of 2' on full match)."""
    mod_tf = (
        'resource "aws_kms_key" "this" {\n  enable_key_rotation = true\n}\n'
        'resource "aws_s3_bucket" "this" {\n  bucket = "b"\n}\n'
        'resource "aws_s3_bucket_public_access_block" "this" {\n'
        '  bucket = aws_s3_bucket.this.id\n  block_public_acls = true\n  block_public_policy = true\n'
        '  ignore_public_acls = true\n  restrict_public_buckets = true\n}\n'
        'resource "aws_security_group" "this" {\n  ingress { from_port = 5432\n to_port = 5432\n protocol = "tcp"\n cidr_blocks = ["10.0.0.0/16"] }\n}\n'
        'resource "aws_cloudwatch_log_group" "this" {\n  name = "/app/log"\n  retention_in_days = 90\n}\n'
    )
    _, by_id = _scan_and_match(
        tmp_path,
        "r7_14_multidir",
        {"envs/dev/main.tf": mod_tf, "envs/prod/main.tf": mod_tf},
    )
    assert by_id["AP-12"].status == "PATTERN_FOUND"
    assert "2 checked KMS key resource(s)" in by_id["AP-12"].answer_draft
    assert by_id["AP-14"].status == "PATTERN_FOUND"
    assert "2 checked storage policy resource(s)" in by_id["AP-14"].answer_draft
    assert by_id["AP-20"].status == "PATTERN_FOUND"
    assert "across 2 Terraform aws_security_group" in by_id["AP-20"].answer_draft
    assert "1 of 2" not in by_id["AP-20"].answer_draft
    assert by_id["AP-25"].status == "PATTERN_FOUND"
    assert "2 checked log group(s)" in by_id["AP-25"].answer_draft


def test_r7_15_and_17_ap13_stop_reasons_and_cloudfront_literal_checks(tmp_path: Path) -> None:
    """R7-15 & R7-17: Accurate AP-13 stop reasons (var protocol, CF default cert, CF allow-all, GWLB) and non-literal CF policy halts."""
    # Non-literal LB listener protocol
    _, by_var_p = _scan_and_match(
        tmp_path,
        "r7_15_var_proto",
        {"main.tf": 'resource "aws_lb_listener" "t" {\n  protocol = var.proto\n  default_action { type = "forward" }\n}\n'},
    )
    assert by_var_p["AP-13"].status == "ANDON_STOP"
    assert "non-literal listener protocol" in by_var_p["AP-13"].answer_draft
    assert "accept plaintext HTTP" not in by_var_p["AP-13"].answer_draft

    # CloudFront default cert + min proto -> specific default-cert reason
    cf_tpl = (
        'resource "aws_cloudfront_distribution" "cdn" {\n'
        '  default_cache_behavior {\n    viewer_protocol_policy = %s\n  }\n'
        '  viewer_certificate {\n%s\n  }\n}\n'
    )
    _, by_def_cert = _scan_and_match(
        tmp_path,
        "r7_15_cf_def",
        {"main.tf": cf_tpl % ('"redirect-to-https"', '    cloudfront_default_certificate = true\n    minimum_protocol_version = "TLSv1.2_2021"')},
    )
    assert by_def_cert["AP-13"].status == "ANDON_STOP"
    assert "default CloudFront certificate" in by_def_cert["AP-13"].answer_draft

    # CloudFront allow-all -> specific viewer_protocol_policy reason
    _, by_allow_all = _scan_and_match(
        tmp_path,
        "r7_15_cf_allow",
        {"main.tf": cf_tpl % ('"allow-all"', '    acm_certificate_arn = var.arn\n    minimum_protocol_version = "TLSv1.2_2021"')},
    )
    assert by_allow_all["AP-13"].status == "ANDON_STOP"
    assert "viewer_protocol_policy" in by_allow_all["AP-13"].answer_draft

    # R7-17: Non-literal viewer_protocol_policy and non-literal cloudfront_default_certificate must halt
    _, by_var_vpp = _scan_and_match(
        tmp_path,
        "r7_17_var_vpp",
        {"main.tf": cf_tpl % ("var.vpp", '    acm_certificate_arn = var.arn\n    minimum_protocol_version = "TLSv1.2_2021"')},
    )
    assert by_var_vpp["AP-13"].status == "ANDON_STOP"

    _, by_var_dc = _scan_and_match(
        tmp_path,
        "r7_17_var_dc",
        {"main.tf": cf_tpl % ('"redirect-to-https"', '    cloudfront_default_certificate = var.acm_arn == null\n    minimum_protocol_version = "TLSv1.2_2021"')},
    )
    assert by_var_dc["AP-13"].status == "ANDON_STOP"

    # Valid CloudFront control must pass
    _, by_cf_ok = _scan_and_match(
        tmp_path,
        "r7_17_cf_ok",
        {"main.tf": cf_tpl % ('"redirect-to-https"', '    acm_certificate_arn = var.arn\n    minimum_protocol_version = "TLSv1.2_2021"')},
    )
    assert by_cf_ok["AP-13"].status == "PATTERN_FOUND"

    # Gateway LB listener must NOT say "accept plaintext HTTP"
    gwlb_tf = (
        'resource "aws_lb" "gw" {\n  name = "gw"\n  load_balancer_type = "gateway"\n}\n'
        'resource "aws_lb_listener" "gw" {\n  load_balancer_arn = aws_lb.gw.arn\n  default_action { type = "forward" }\n}\n'
    )
    _, by_gw = _scan_and_match(tmp_path, "r7_15_gwlb", {"main.tf": gwlb_tf})
    assert by_gw["AP-13"].status == "ANDON_STOP"
    assert "accept plaintext HTTP" not in by_gw["AP-13"].answer_draft


def test_r7_16_s3_inline_sse_and_versioning(tmp_path: Path) -> None:
    """R7-16: Legacy inline S3 SSE-KMS and versioning blocks match AP-11/AP-26; inline AES256 or disabled versioning halt."""
    good_inline = (
        'resource "aws_kms_key" "k" {\n  enable_key_rotation = true\n}\n'
        'resource "aws_s3_bucket" "logs" {\n  bucket = "acme-logs"\n'
        '  versioning {\n    enabled = true\n  }\n'
        '  server_side_encryption_configuration {\n    rule {\n      apply_server_side_encryption_by_default {\n'
        '        sse_algorithm = "aws:kms"\n        kms_master_key_id = aws_kms_key.k.arn\n      }\n    }\n  }\n}\n'
        'resource "aws_s3_bucket_public_access_block" "logs" {\n  bucket = aws_s3_bucket.logs.id\n'
        '  block_public_acls = true\n  block_public_policy = true\n  ignore_public_acls = true\n  restrict_public_buckets = true\n}\n'
    )
    _, by_ok = _scan_and_match(tmp_path, "r7_16_good", {"main.tf": good_inline})
    assert by_ok["AP-11"].status == "PATTERN_FOUND"
    assert by_ok["AP-26"].status == "PATTERN_FOUND"

    bad_inline = (
        'resource "aws_s3_bucket" "logs" {\n  bucket = "acme-logs"\n'
        '  versioning {\n    enabled = false\n  }\n'
        '  server_side_encryption_configuration {\n    rule {\n      apply_server_side_encryption_by_default {\n'
        '        sse_algorithm = "AES256"\n      }\n    }\n  }\n}\n'
    )
    _, by_bad = _scan_and_match(tmp_path, "r7_16_bad", {"main.tf": bad_inline})
    assert by_bad["AP-11"].status == "ANDON_STOP"
    assert by_bad["AP-26"].status == "ANDON_STOP"


def test_r7_18_linear_time_tf_deep_nesting_tfvars_and_docker_args(tmp_path: Path) -> None:
    """R7-18: Deeply nested HCL policy, large tfvars, and 25k Dockerfile ARG lines complete well under 3s."""
    t0 = time.monotonic()
    nested_tf = 'resource "aws_s3_bucket_policy" "p" {\n  bucket = "b"\n  policy = jsonencode(\n' + "{ a =\n" * 6000 + "1\n" + "}\n" * 6000 + ")\n}\n"
    _, by_nest = _scan_and_match(tmp_path, "r7_18_nest", {"main.tf": nested_tf})
    assert time.monotonic() - t0 < 3.0
    assert by_nest["AP-13"].status == "ANDON_STOP"

    t1 = time.monotonic()
    big_tfvars = "".join(f"v{i} = {i}\n" for i in range(40000))
    _scan_and_match(
        tmp_path,
        "r7_18_tfvars",
        {"main.tf": 'resource "aws_kms_key" "k" {\n  enable_key_rotation = true\n}\n', "terraform.tfvars": big_tfvars},
    )
    assert time.monotonic() - t1 < 3.0

    t2 = time.monotonic()
    big_df = "FROM python:3.12.4-slim\n" + "".join(f"ARG A{i}=v{i}\n" for i in range(25000)) + "USER app\n"
    _, by_df = _scan_and_match(tmp_path, "r7_18_df", {"Dockerfile": big_df})
    assert time.monotonic() - t2 < 3.0
    assert by_df["AP-17"].status == "PATTERN_FOUND"


def test_r7_19_non_dockerfile_config_files_excluded(tmp_path: Path) -> None:
    """R7-19: Workflow/script/schema files starting with `dockerfile` are not treated as Dockerfiles; real FROM-less Dockerfile still halts."""
    good_df = "FROM python:3.12.4-slim\nUSER app\n"
    _, by_ok = _scan_and_match(
        tmp_path,
        "r7_19_ok",
        {
            "Dockerfile": good_df,
            ".github/workflows/dockerfile-lint.yml": "name: lint\n",
            "scripts/dockerfile-lint.sh": "#!/bin/sh\nhadolint Dockerfile\n",
            "schemas/dockerfile.schema.json": '{"type": "object"}\n',
        },
    )
    assert by_ok["AP-17"].status == "PATTERN_FOUND"
    assert by_ok["AP-18"].status == "PATTERN_FOUND"

    _, by_bad = _scan_and_match(
        tmp_path,
        "r7_19_nofrom",
        {"Dockerfile": good_df, "Dockerfile.broken": "RUN echo hi\nUSER app\n"},
    )
    assert by_bad["AP-17"].status == "ANDON_STOP"
    assert by_bad["AP-18"].status == "ANDON_STOP"


def test_r7_20_sg_id_passthrough_into_module_does_not_halt_ap20(tmp_path: Path) -> None:
    """R7-20: Passing existing SG IDs (`security_group_ids`, `vpc_security_group_ids`, `create_security_group = false`) does not halt AP-20; SG-creating modules still halt."""
    sg_tf = (
        'resource "aws_security_group" "app" {\n'
        '  ingress { from_port = 443\n to_port = 443\n protocol = "tcp"\n cidr_blocks = ["10.0.0.0/8"] }\n}\n'
    )
    passthrough_mod = (
        'module "ecs" {\n  source = "terraform-aws-modules/ecs/aws//modules/service"\n'
        '  security_group_ids = [aws_security_group.app.id]\n  create_security_group = false\n}\n'
        'module "lam" {\n  source = "terraform-aws-modules/lambda/aws"\n'
        '  vpc_security_group_ids = [aws_security_group.app.id]\n}\n'
    )
    _, by_ok = _scan_and_match(tmp_path, "r7_20_ok", {"sg.tf": sg_tf, "mod.tf": passthrough_mod})
    assert by_ok["AP-20"].status == "PATTERN_FOUND"

    creating_mod = (
        'module "ecs" {\n  source = "git::https://example.com/ecs.git"\n'
        '  custom_ingress_rules = [{ from_port = 8080, to_port = 8080 }]\n}\n'
    )
    _, by_bad = _scan_and_match(tmp_path, "r7_20_bad", {"sg.tf": sg_tf, "mod.tf": creating_mod})
    assert by_bad["AP-20"].status == "ANDON_STOP"


def test_r7_21_omitted_log_group_retention_halts_neutrally_and_quoted_key_parsed(tmp_path: Path) -> None:
    """R7-21: Omitted retention_in_days halts AP-25 neutrally; explicit 0 matches as never expire (explicit); quoted key parsed."""
    _, by_omit = _scan_and_match(
        tmp_path,
        "r7_21_omit",
        {"main.tf": 'resource "aws_cloudwatch_log_group" "app" {\n  name = "/acme/app"\n}\n'},
    )
    assert by_omit["AP-25"].status == "ANDON_STOP"
    assert "omit `retention_in_days`; provider default (never expire) applies" in by_omit["AP-25"].answer_draft

    _, by_zero = _scan_and_match(
        tmp_path,
        "r7_21_zero",
        {"main.tf": 'resource "aws_cloudwatch_log_group" "app" {\n  name = "/acme/app"\n  retention_in_days = 0\n}\n'},
    )
    assert by_zero["AP-25"].status == "PATTERN_FOUND"
    assert "never expire (explicit)" in by_zero["AP-25"].answer_draft

    _, by_quoted = _scan_and_match(
        tmp_path,
        "r7_21_quoted",
        {"main.tf": 'resource "aws_cloudwatch_log_group" "app" {\n  name = "/acme/app"\n  "retention_in_days" = 1\n}\n'},
    )
    assert by_quoted["AP-25"].status == "ANDON_STOP"
    assert "below 30 days" in by_quoted["AP-25"].answer_draft


def test_r7_22_and_28_sk_variants_trailing_suffix_and_linear_perf(tmp_path: Path) -> None:
    """R7-22 & R7-28: sk-or-v1/sk-admin/ghp_..._old are detected & redacted (including paths); sk- CSS classes rejected; linear <1s on pathological sk- lines."""
    from aegis_prep.redactor import extract_secret_matches, redact_path_for_output, redact_text

    k_or = "sk-or-v1-" + "3f9a1c7e5b2d4f60" * 4
    k_adm = "sk-admin-Qm7xT2pLw9ZrB4nKc6VhJ8sDfG3aYe5uN1oPiX0tRbWz"
    k_ghp = "ghp_aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX4_old"
    for tok in (k_or, k_adm, k_ghp):
        assert extract_secret_matches(tok), f"must detect {tok[:16]}"
        red, cnt = redact_text(tok, skip_placeholders=False)
        assert cnt >= 1 and tok[:20] not in red

    assert k_or not in redact_path_for_output(f"cfg/{k_or}.py")
    assert extract_secret_matches(".sk-toggleable__label-arrow { color: red; }") == []

    # R7-28: 20 lines x 19,000 chars of repeated `sk-` must finish in <1.0s
    t0 = time.monotonic()
    big_sk = "\n".join("# " + "sk-" * 6333 for _ in range(20)) + "\n"
    _scan_and_match(tmp_path, "r7_28_sk_perf", {"app/a.py": big_sk})
    assert time.monotonic() - t0 < 1.0


def test_r7_23_url_credentials_with_trailing_at_ref_or_query_email(tmp_path: Path) -> None:
    """R7-23: URLs with credentials followed by @ref or ?email=a@b are detected & masked; port/path URLs without userinfo stay clean."""
    pw = "Gh7kQ2mX9pLw4ZrT"
    repo = tmp_path / "r7_23_url"
    repo.mkdir()
    (repo / "requirements.txt").write_text(
        f"internal-lib @ git+https://build:{pw}@git.example.com/acme/internal-lib.git@v1.2.0\n",
        encoding="utf-8",
        newline="\n",
    )
    (repo / "client.py").write_text(
        f'URL = "https://svc:{pw}@api.example.com/v1/users?email=ops@example.com"\n'
        'SAFE = "https://example.com:8443/path/user@host"\n',
        encoding="utf-8",
        newline="\n",
    )
    out = tmp_path / "r7_23_out"
    rc = cli_main(["scan", "--repo", str(repo), "--out", str(out), "--include-snippets"])
    assert rc == 0
    raw_json = (out / "scan_facts.json").read_text(encoding="utf-8")
    raw_html = (out / "evidence_room_report.html").read_text(encoding="utf-8")
    assert pw not in raw_json and pw not in raw_html
    data = json.loads(raw_json)
    assert data["stats"]["hardcoded_secrets_detected"] == 2


def test_r7_24_and_27_no_overbroad_exemptions_and_clean_k8s_refs_auth_flags_bypass(tmp_path: Path) -> None:
    """R7-24 & R7-27: cookie_secret / %40 mongo / $pw / slash-b64 / new_password detected; K8s secret refs / *_AUTH flags / bypass stay clean."""
    bad_files = {
        "app/web.py": 'settings = {"cookie_secret": "Zq8mW2nR7tYp4KdL9vXc3BhJ"}\n',
        "app/db.py": 'URI = "mongodb+srv://svc:P%40ssQm7xT2pLw9Zr@cluster0.ab1cd.mongodb.net/app"\n',
        "app/reset.py": 'new_password = "Xk3Lm9Qw2Rt7Yp5Zs8Vb4Nc6"\n',
        "app/key.py": 'SECRET_KEY = "/Ab3Cd4Ef5Gh6Ij7+Kl8Mn9=="\n',
        "src/s.js": 'app.use(session({ secret: "aB3xY9z1 cD4wV8q2" }));\n',
    }
    scan_bad, by_bad = _scan_and_match(tmp_path, "r7_24_bad", bad_files)
    assert scan_bad.stats["hardcoded_secrets_detected"] == 5
    assert by_bad["AP-04"].status == "ANDON_STOP"

    clean_files = {
        "app/main.py": 'import os\nK = os.environ["OPENAI_API_KEY"]\nbypass = "localhost,127.0.0.1,.internal"\ncompass = "north-east"\n',
        "helm/values.yaml": (
            "postgresql:\n  auth:\n    existingSecret: my-release-postgresql\n"
            "ingress:\n  tlsSecret: wildcard-example-com-tls\n"
            "imagePullSecret: regcred-private\n"
            "grafana:\n  passwordSecret: grafana-admin-credentials\n"
        ),
        "docker-compose.yml": (
            "services:\n  web:\n    environment:\n"
            "      - REQUIRE_AUTH=enabled\n      BASIC_AUTH: disabled\n"
        ),
    }
    scan_ok, by_ok = _scan_and_match(tmp_path, "r7_27_clean", clean_files)
    assert scan_ok.stats["hardcoded_secrets_detected"] == 0
    assert by_ok["AP-04"].status == "PATTERN_FOUND"


def test_r7_25_env_fallback_and_const_def_lines_withheld_in_snippets(tmp_path: Path) -> None:
    """R7-25: env_secret_literal_fallback lines and constant default definitions never leak into JSON/HTML under --include-snippets."""
    s1 = "u7Xk3Lm9Qw2Rt7Yp5Zs8Vb4Nc6Hd1Jf0Ga"
    s2 = "Mw3Kq8Zr5Tn2Yb7Lc4Xv9Hd6"
    s3 = "Zb9Jy4Ax2Yp7Lq5Km8Nt3Vr6"
    repo = tmp_path / "r7_25_repo"
    repo.mkdir()
    (repo / "settings.py").write_text(
        "import environ\nenv = environ.Env()\n"
        f'SECRET_KEY = env("SECRET_KEY", default="{s1}")\n'
        "SECURE_SSL_REDIRECT = True\n",
        encoding="utf-8",
        newline="\n",
    )
    (repo / "cfg.py").write_text(
        "from pydantic import Field\nfrom pydantic_settings import BaseSettings\n"
        f'class S(BaseSettings):\n    api_key: str = Field(default="{s2}")\n',
        encoding="utf-8",
        newline="\n",
    )
    (repo / "const_fb.py").write_text(
        "import os\nfrom openai import OpenAI\n"
        f'_DEV = "{s3}"\nKEY = os.getenv("OPENAI_API_KEY", _DEV)\nc = OpenAI(api_key=KEY)\n',
        encoding="utf-8",
        newline="\n",
    )
    out = tmp_path / "r7_25_out"
    rc = cli_main(["scan", "--repo", str(repo), "--out", str(out), "--include-snippets"])
    assert rc == 0
    raw_json = (out / "scan_facts.json").read_text(encoding="utf-8")
    raw_html = (out / "evidence_room_report.html").read_text(encoding="utf-8")
    for sv in (s1, s2, s3):
        assert sv not in raw_json, f"{sv} leaked in JSON"
        assert sv not in raw_html, f"{sv} leaked in HTML"


def test_r7_26_multiline_wrapped_secret_assignments_detected_and_withheld(tmp_path: Path) -> None:
    """R7-26: Formatter-wrapped next-line assignments (Prettier TS, Black/paren Python, YAML, JSON) are detected and withheld."""
    w = "9f2c7a1e5b3d4f6081a2c3e4f5a6b7c8d9e0f1a2b3c4d5e6f708192a3b4c5d6e"
    repo = tmp_path / "r7_26_repo"
    repo.mkdir()
    (repo / "session.ts").write_text(
        f'const SESSION_SIGNING_SECRET =\n  "{w}";\nexport const x = SESSION_SIGNING_SECRET;\n',
        encoding="utf-8",
        newline="\n",
    )
    (repo / "settings.py").write_text(
        f'SECRET_KEY = (\n    "{w}"\n)\n',
        encoding="utf-8",
        newline="\n",
    )
    (repo / "compose.yml").write_text(
        f"services:\n  web:\n    environment:\n      SESSION_SECRET:\n        {w}\n",
        encoding="utf-8",
        newline="\n",
    )
    (repo / "default.json").write_text(
        f'{{\n  "secret":\n    "{w}"\n}}\n',
        encoding="utf-8",
        newline="\n",
    )
    out = tmp_path / "r7_26_out"
    rc = cli_main(["scan", "--repo", str(repo), "--out", str(out), "--include-snippets"])
    assert rc == 0
    raw_json = (out / "scan_facts.json").read_text(encoding="utf-8")
    raw_html = (out / "evidence_room_report.html").read_text(encoding="utf-8")
    assert w not in raw_json and w not in raw_html
    data = json.loads(raw_json)
    assert data["stats"]["hardcoded_secrets_detected"] == 4


def test_r7_29_dsn_passwords_with_question_and_hash_detected_and_redacted(tmp_path: Path) -> None:
    """R7-29: DSN passwords containing `?` or `#` are detected and redacted, while no-userinfo URLs with @ in query/path are not."""
    pw1 = "IadkhtW3cc50jFCs50"
    pw2 = "BSMvipw5f3IXOSxvwf"
    env_ok = "import os\nfrom openai import OpenAI\nclient = OpenAI(api_key=os.environ['OPENAI_API_KEY'])\n"
    repo = tmp_path / "r7_29_dsn"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "db.py").write_text(
        env_ok
        + f'DATABASE_URL = "postgresql://app:Pr0d?{pw1}@db.internal.acme.io:5432/prod"\n'
        + f'MQ_URL = "amqp://svc:X#{pw2}@mq.internal.acme.io:5672/"\n',
        encoding="utf-8",
        newline="\n",
    )
    out = tmp_path / "r7_29_out"
    rc = cli_main(["scan", "--repo", str(repo), "--out", str(out), "--include-snippets"])
    assert rc == 0
    raw_json = (out / "scan_facts.json").read_text(encoding="utf-8")
    raw_html = (out / "evidence_room_report.html").read_text(encoding="utf-8")
    assert pw1 not in raw_json and pw1 not in raw_html
    assert pw2 not in raw_json and pw2 not in raw_html
    data = json.loads(raw_json)
    assert data["stats"]["hardcoded_secrets_detected"] == 2
    assert data["questionnaire_summary"]["andon_stop_count"] == 30
    _, by_q = _scan_and_match(
        tmp_path,
        "r7_29_match",
        {
            "app/db.py": (
                env_ok
                + f'DATABASE_URL = "postgresql://app:Pr0d?{pw1}@db.internal.acme.io:5432/prod"\n'
                + f'MQ_URL = "amqp://svc:X#{pw2}@mq.internal.acme.io:5672/"\n'
            )
        },
    )
    assert by_q["AP-04"].status == "ANDON_STOP"

    # Control: URL without userinfo but with @ in query string must not be flagged
    _, by_clean = _scan_and_match(
        tmp_path,
        "r7_29_clean_url",
        {"app/db.py": env_ok + 'U = "https://api.example.com/v1/users?email=ops@example.com"\n'},
    )
    assert by_clean["AP-04"].status == "PATTERN_FOUND"


def test_r7_30_dockerfile_txt_tmpl_j2_evaluated_when_from_present(tmp_path: Path) -> None:
    """R7-30: Dockerfile.prod.txt / Dockerfile.tmpl / Dockerfile.j2 / Dockerfile.template with FROM lines are evaluated."""
    good_df = "FROM python:3.12.4-slim\nRUN useradd -m app\nUSER app\nCMD [\"python\", \"-m\", \"app\"]\n"
    for name, extra in (
        ("txt", {"Dockerfile.prod.txt": "FROM ubuntu:latest\nRUN apt-get update\n"}),
        ("tmpl", {"images/api/Dockerfile.tmpl": "FROM ubuntu:latest\nUSER root\n"}),
        ("j2", {"deploy/Dockerfile.j2": "FROM node:latest\nRUN npm ci\n"}),
    ):
        files = {"Dockerfile": good_df, **extra}
        _, by_q = _scan_and_match(tmp_path, f"r7_30_{name}", files)
        assert by_q["AP-17"].status == "ANDON_STOP", name
        assert by_q["AP-18"].status == "ANDON_STOP", name

    # Standalone template Dockerfile (outside EXCLUDED_DIRS) must halt for root USER and floating tag, not "no Dockerfile found"
    _, by_only = _scan_and_match(
        tmp_path,
        "r7_30_only_tmpl",
        {"deploy/Dockerfile.template": "FROM ubuntu:latest\nUSER root\n"},
    )
    assert by_only["AP-17"].status == "ANDON_STOP"
    assert "root/admin" in by_only["AP-17"].answer_draft.lower()
    assert by_only["AP-18"].status == "ANDON_STOP"
    assert "ubuntu:latest" in by_only["AP-18"].answer_draft


def test_r7_31_vercel_ai_gateway_string_model_flagged_as_commercial(tmp_path: Path) -> None:
    """R7-31: `ai` package with string-literal `model: 'openai/gpt-4o'` halts AP-02 when paired with Bedrock, while `model: bedrock(...)` stays PATTERN_FOUND."""
    br = "import boto3\nc = boto3.client('bedrock-runtime')\nr = c.converse(modelId='anthropic.claude-3-5-sonnet-20240620-v1:0', messages=[])\n"
    _, by_gw = _scan_and_match(
        tmp_path,
        "r7_31_gw",
        {
            "app.py": br,
            "web/api.ts": "import { generateText } from 'ai';\nexport const r = await generateText({ model: 'openai/gpt-4o', prompt: 'hi' });\n",
        },
    )
    assert by_gw["AP-02"].status == "ANDON_STOP"

    _, by_ok = _scan_and_match(
        tmp_path,
        "r7_31_bedrock",
        {
            "app.py": br,
            "web/api.ts": "import { bedrock } from '@ai-sdk/amazon-bedrock';\nimport { generateText } from 'ai';\nexport const r = await generateText({ model: bedrock('anthropic.claude-3-5-sonnet-20240620-v1:0'), prompt: 'hi' });\n",
        },
    )
    assert by_ok["AP-02"].status == "PATTERN_FOUND"


def test_r7_32_messages_with_standalone_numbers_exempted(tmp_path: Path) -> None:
    """R7-32: Whitespace-containing validation messages with standalone numbers (no >=6-char alphanumeric token word) are not flagged as secrets."""
    env_ok = "import os\nfrom openai import OpenAI\nclient = OpenAI(api_key=os.environ['OPENAI_API_KEY'])\n"
    _, by_msg = _scan_and_match(
        tmp_path,
        "r7_32_msg",
        {
            "app/m.py": (
                env_ok
                + 'ERR_PASSWORD = "Password must be at least 8 characters"\n'
                + 'TOKEN_HELP = "Tokens expire after 30 minutes"\n'
            )
        },
    )
    assert by_msg["AP-04"].status == "PATTERN_FOUND"

    # Space-containing secret with >=6-char alphanumeric word must still be flagged
    _, by_sec = _scan_and_match(
        tmp_path,
        "r7_32_sec",
        {"app/m.py": env_ok + 'SESSION_SECRET = "ZAKruhF4 uZuI5kBG"\n'},
    )
    assert by_sec["AP-04"].status == "ANDON_STOP"


def test_r7_33_dsn_arbitrary_schemes_and_template_hosts(tmp_path: Path) -> None:
    """R7-33: Arbitrary scheme:// URLs (sftp, ssh, clickhouse, etc.) and template/multi-host authorities are detected & redacted, while placeholders and no-userinfo URLs stay clean."""
    env_ok = "import os\nfrom openai import OpenAI\nclient = OpenAI(api_key=os.environ['OPENAI_API_KEY'])\n"
    pw = "9DAOkNe9YMHHhqg4"
    pos_urls = [
        ("sftp", f"sftp://deploy:{pw}@files.example.org/upload"),
        ("ssh", f"ssh://git:{pw}@git.example.org/acme/repo.git"),
        ("clickhouse", f"clickhouse://default:{pw}@ch.internal:9000/default"),
        ("env_host", f"postgresql://app:{pw}@${{DB_HOST}}:5432/prod"),
        ("fstring_host", f"postgresql://app:{pw}@{{host}}:5432/prod"),
        ("dollar_host", f"postgresql://app:{pw}@$DB_HOST:5432/prod"),
        ("pyfmt_host", f"postgresql://app:{pw}@%(db_host)s:5432/prod"),
        ("angle_host", f"postgresql://app:{pw}@<db-host>:5432/prod"),
        ("jinja_host", f"postgresql://app:{pw}@{{{{db_host}}}}:5432/prod"),
        ("multi_host", f"mongodb://app:{pw}@m1.example.com:27017,m2.example.com:27017/db?replicaSet=rs0"),
    ]
    for label, url in pos_urls:
        repo = tmp_path / f"r7_33_pos_{label}"
        (repo / "app").mkdir(parents=True)
        (repo / "app" / "db.py").write_text(
            env_ok + f'U = "{url}"\nimport subprocess\nsubprocess.run(cmd, shell=True)\n',
            encoding="utf-8",
            newline="\n",
        )
        out = tmp_path / f"r7_33_out_{label}"
        rc = cli_main(["scan", "--repo", str(repo), "--out", str(out), "--include-snippets"])
        assert rc == 0, label
        raw_json = (out / "scan_facts.json").read_text(encoding="utf-8")
        raw_html = (out / "evidence_room_report.html").read_text(encoding="utf-8")
        assert pw not in raw_json and pw not in raw_html, label
        data = json.loads(raw_json)
        assert data["stats"]["hardcoded_secrets_detected"] == 1, label

    neg_urls = [
        ("email_query", "https://api.example.com/v1/users?email=ops@example.com"),
        ("email_path", "http://localhost:3000/users/me@example.com"),
        ("user_only", "https://deploy@git.example.org/acme/repo.git"),
        ("placeholder_angle", "postgres://user:<password>@db.example.com:5432/app"),
        ("placeholder_braces", "postgresql://{user}:{password}@{host}:5432/{db}"),
        ("placeholder_env", "postgresql://${DB_USER}:${DB_PASSWORD}@${DB_HOST}:5432/app"),
        ("host_port_path", "http://internal-proxy:8080/path@v2"),
        ("npm_scope", "https://registry.npmjs.org/@types/node"),
    ]
    for label, url in neg_urls:
        _, by_q = _scan_and_match(
            tmp_path,
            f"r7_33_neg_{label}",
            {"app/db.py": env_ok + f'U = "{url}"\n'},
        )
        assert by_q["AP-04"].status == "PATTERN_FOUND", label
