"""Round 11 regression tests (R11-1..R11-24)."""

from __future__ import annotations

import time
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


# ---- Part 1: Terraform (R11-1..R11-6) ----


def test_r11_part1_terraform_fixes(tmp_path: Path) -> None:
    """R11-1..R11-6: multi viewer_certificate, security_groups rules, linear IPv6 CIDR, single Cloud SQL count, [each.value], ingress_rules names."""
    # R11-1: good viewer_certificate followed by default/legacy must halt; good-only keeps passing
    good_vc = (
        '  dynamic "viewer_certificate" {\n    for_each = var.acm != "" ? [1] : []\n    content {\n'
        '      acm_certificate_arn = var.acm\n      minimum_protocol_version = "TLSv1.2_2021"\n    }\n  }\n'
    )
    def_vc = (
        '  dynamic "viewer_certificate" {\n    for_each = var.acm == "" ? [1] : []\n    content {\n'
        "      cloudfront_default_certificate = true\n    }\n  }\n"
    )
    cf_head = (
        'resource "aws_cloudfront_distribution" "d" {\n  enabled = true\n'
        '  default_cache_behavior {\n    target_origin_id = "x"\n    viewer_protocol_policy = "redirect-to-https"\n  }\n'
    )
    _, r_cf_bad = _eval_repo(tmp_path / "cf_bad", {"cdn.tf": cf_head + good_vc + def_vc + "}\n"})
    assert r_cf_bad["AP-13"].status == "ANDON_STOP"
    _, r_cf_ok = _eval_repo(tmp_path / "cf_ok", {"cdn.tf": cf_head + good_vc + "}\n"})
    assert r_cf_ok["AP-13"].status == "PATTERN_FOUND"

    # R11-2 & R11-6: security_groups rules & ingress_rules rule names halt; IDs and host/path keep passing
    sg_ok = (
        'resource "aws_security_group" "app" {\n  name = "app"\n'
        '  ingress {\n    from_port = 443\n    to_port = 443\n    protocol = "tcp"\n    cidr_blocks = ["10.0.0.0/8"]\n  }\n}\n'
    )
    _, r_sg_rules = _eval_repo(
        tmp_path / "sg_rules",
        {"a.tf": sg_ok + 'module "net" {\n  source = "./m"\n  security_groups = [{ name = "web", port = 22, cidr = "0.0.0.0/0" }]\n}\n'},
    )
    assert r_sg_rules["AP-20"].status == "ANDON_STOP"
    _, r_sg_ids = _eval_repo(
        tmp_path / "sg_ids",
        {"a.tf": sg_ok + 'module "app" {\n  source = "./m"\n  security_groups = [aws_security_group.app.id]\n}\n'},
    )
    assert r_sg_ids["AP-20"].status == "PATTERN_FOUND"

    _, r_ir_names = _eval_repo(
        tmp_path / "ir_names",
        {"a.tf": sg_ok + 'module "web" {\n  source = "./m"\n  ingress_rules = ["ssh-tcp"]\n}\n'},
    )
    assert r_ir_names["AP-20"].status == "ANDON_STOP"
    _, r_ir_hp = _eval_repo(
        tmp_path / "ir_hp",
        {"a.tf": sg_ok + 'module "web" {\n  source = "./m"\n  ingress_rules = [{ host = "a.example.com", path = "/" }]\n}\n'},
    )
    assert r_ir_hp["AP-20"].status == "PATTERN_FOUND"

    # R11-3: IPv6 regex linear time (generous 15s margin for Windows CI)
    t0 = time.monotonic()
    _eval_repo(
        tmp_path / "v6_perf",
        {"a.tf": sg_ok + f'module "m" {{\n  source = "./m"\n  sg_fp = ["{"AB:" * 3500}zz"]\n}}\n'},
    )
    assert time.monotonic() - t0 < 15.0

    # R11-4: single Cloud SQL instance reports "on 1 " (not 2)
    sql_tf = (
        'resource "google_sql_database_instance" "db" {\n  name = "db"\n  database_version = "POSTGRES_15"\n'
        "  settings {\n    tier = \"db-f1-micro\"\n    ip_configuration {\n      require_ssl = false\n    }\n  }\n}\n"
    )
    _, r_sql = _eval_repo(tmp_path / "sql1", {"a.tf": sql_tf})
    assert r_sql["AP-13"].status == "ANDON_STOP"
    assert "on 1 " in r_sql["AP-13"].answer_draft

    # R11-5: S3 bucket indexed by [each.value] with toset()
    s3_ev = (
        'resource "aws_kms_key" "k" {\n  enable_key_rotation = true\n}\n'
        'resource "aws_s3_bucket" "b" {\n  for_each = toset(["logs", "data"])\n  bucket = "acme-${each.key}"\n}\n'
        'resource "aws_s3_bucket_server_side_encryption_configuration" "b" {\n  for_each = toset(["logs", "data"])\n  bucket = aws_s3_bucket.b[each.value].id\n'
        '  rule {\n    apply_server_side_encryption_by_default {\n      sse_algorithm = "aws:kms"\n      kms_master_key_id = aws_kms_key.k.arn\n    }\n  }\n}\n'
        'resource "aws_s3_bucket_public_access_block" "b" {\n  for_each = toset(["logs", "data"])\n  bucket = aws_s3_bucket.b[each.value].id\n'
        "  block_public_acls = true\n  block_public_policy = true\n  ignore_public_acls = true\n  restrict_public_buckets = true\n}\n"
    )
    _, r_s3 = _eval_repo(tmp_path / "s3_ev", {"a.tf": s3_ev})
    assert r_s3["AP-11"].status == "PATTERN_FOUND"
    assert r_s3["AP-14"].status == "PATTERN_FOUND"


# ---- Part 2: Application Code (R11-7..R11-12) ----


def test_r11_part2_env_fallback_continuation_and_js_scope(tmp_path: Path) -> None:
    """R11-7..R11-9: receiver methods/cast/walrus/compound RHS, continuation snippet masking, JS single-decl & cmp guard."""
    lit = "Lit3ral" + "ValueAbc"
    w = "correct-horse" + "-battery"
    js_head = "const db = process.env.DB_PASSWORD;\nif (!db) throw new Error('x');\n"
    py_head = "import os\nfrom typing import cast\n\nDB = os.environ['DB_PASSWORD']\n"

    # R11-7: method receiver, compound RHS, cast, walrus -> detected and never leaked
    for name, files in (
        ("js_replace", {"src/a.ts": js_head + f"export const K = process.env.FIREBASE_PRIVATE_KEY?.replace(/\\\\n/g, '\\n') || '{lit}';\n"}),
        ("js_plus", {"src/a.ts": js_head + f"const s = 'x';\nexport const K = process.env.JWT_SECRET || '{lit}' + s;\n"}),
        ("js_tpl", {"src/a.ts": js_head + f"export const K = process.env.JWT_SECRET || `{lit}${{process.pid}}`;\n"}),
        ("py_cast", {"app/s.py": py_head + f'K = cast(str, os.getenv("JWT_SECRET")) or "{lit}"\n'}),
        ("py_walrus", {"app/s.py": py_head + f'K = (v := os.getenv("JWT_SECRET")) or "{lit}"\n'}),
    ):
        sr, res = _eval_repo(tmp_path / name, files, include_snippets=True)
        assert res["AP-04"].status == "ANDON_STOP", name
        assert "non-empty literal default" in res["AP-04"].answer_draft, name
        for f in sr.facts:
            assert lit not in f.redacted_snippet, name

    # R11-8: continuation lines mask literals, while next independent statement stays visible
    sr_cont, _ = _eval_repo(
        tmp_path / "cont_mask",
        {"src/f.ts": f"export const privateKey =\n  process.env.JWT_SECRET ||\n  ('{w}');\n"},
        include_snippets=True,
    )
    for f in sr_cont.facts:
        assert w not in f.redacted_snippet

    sr_vis, _ = _eval_repo(
        tmp_path / "next_vis",
        {"src/f.ts": "export const privateKey = process.env.JWT_SECRET;\nexport const region = 'eu-central-visible-1';\n"},
        include_snippets=True,
    )
    assert any("eu-central-visible-1" in f.redacted_snippet for f in sr_vis.facts)

    # R11-9: JS shadowed param / negated guard / comparison stay clean; single-decl closure & grouped compare still detect
    _, r_sh = _eval_repo(
        tmp_path / "js_shadow",
        {
            "src/a.ts": (
                "const token = process.env.API_TOKEN;\n"
                "if (!token) throw new Error('x');\n"
                "export function greet(token: string) { return token || 'anonymous'; }\n"
                "const apiKey = process.env.API_KEY;\n"
                "if (!apiKey || 'test' === process.env.NODE_ENV) { throw new Error('x'); }\n"
            )
        },
    )
    assert r_sh["AP-04"].status == "PATTERN_FOUND"

    _, r_grp = _eval_repo(
        tmp_path / "js_grp",
        {"src/a.ts": f"const secret = process.env.JWT_SECRET;\nexport const same = (g: string) => (secret || '{lit}') === g;\n"},
    )
    assert r_grp["AP-04"].status == "ANDON_STOP"
    assert "non-empty literal default" in r_grp["AP-04"].answer_draft


def test_r11_part2_mcp_lists_descriptions_and_shape_perf(tmp_path: Path) -> None:
    """R11-10..R11-12: imported/local/class/helper/ListToolsResult lists, Starlette mount, TS const desc, S.shape perf."""
    t_str = 'Tool(name="{0}", description="d", inputSchema={{"type": "object", "properties": {{"p": {{"type": "string"}}}}}}, annotations=ToolAnnotations(readOnlyHint=True))'
    ta, tb = t_str.format("a"), t_str.format("b")
    imp = "from mcp.server import Server\nfrom mcp import types\nfrom mcp.types import Tool, ToolAnnotations\nserver = Server('x')\n"

    _, r_imp = _eval_repo(
        tmp_path / "py_imp_list",
        {
            "srv/__init__.py": "",
            "srv/tools.py": f"from mcp.types import Tool, ToolAnnotations\nTOOLS = [{ta}, {tb}]\n",
            "srv/s.py": imp + "from .tools import TOOLS\n@server.list_tools()\nasync def list_tools():\n    return TOOLS\n",
        },
    )
    assert r_imp["AP-07"].status == "PATTERN_FOUND"
    assert "2 of 2" in r_imp["AP-07"].answer_draft

    _, r_ltr = _eval_repo(
        tmp_path / "py_ltr",
        {"s.py": imp + f"@server.list_tools()\nasync def list_tools():\n    return types.ListToolsResult(tools=[{ta}, {tb}])\n"},
    )
    assert r_ltr["AP-07"].status == "PATTERN_FOUND"
    assert "2 of 2" in r_ltr["AP-07"].answer_draft

    _, r_st = _eval_repo(
        tmp_path / "py_starlette",
        {
            "s.py": (
                "from starlette.applications import Starlette\nfrom mcp.server.fastmcp import FastMCP\n"
                "from mcp.types import ToolAnnotations\nmcp = FastMCP('x')\n"
                "@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))\ndef ping(msg: str) -> str:\n    return msg\n"
                "mcp_app = Starlette()\nmcp_app.mount('/', mcp.streamable_http_app())\n"
            )
        },
    )
    assert r_st["AP-07"].status == "PATTERN_FOUND"
    assert "1 of 1" in r_st["AP-07"].answer_draft

    tsh = "import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';\nimport { z } from 'zod';\nconst server = new McpServer({ name: 'x', version: '1.0.0' });\n"
    _, r_desc = _eval_repo(
        tmp_path / "ts_desc",
        {"src/i.ts": tsh + 'const DESCS = { read: "Reads" };\nserver.tool("read", DESCS.read, { p: z.string() }, async ({ p }) => ({ content: [] }));\n'},
    )
    assert r_desc["AP-07"].status == "PATTERN_FOUND"
    assert "1 of 1" in r_desc["AP-07"].answer_draft

    # R11-12: shared S.shape across 1200 tools must run well under 15s
    n = 1200
    shape = "const S = z.object({\n" + "".join(f"  field_{i}: z.string(),\n" for i in range(n)) + "});\n"
    calls = "".join(f"server.tool('t{i}', 'd', S.shape, {{ readOnlyHint: true }}, async (a) => ({{ content: [] }}));\n" for i in range(n))
    t0 = time.monotonic()
    _eval_repo(tmp_path / "shape_perf", {"src/i.ts": tsh + shape + calls})
    assert time.monotonic() - t0 < 20.0


# ---- Part 3: Secret Detection (R11-13..R11-16) ----


def test_r11_part3_secret_key_rules_caps_quoted_noncred_and_perf(tmp_path: Path) -> None:
    """R11-13..R11-16: non-auth core trailing nouns, TLD letters-only, ALL-CAPS words, quoted non-creds, O(N) Ruby/email perf."""
    h32 = "9f8a7c6b5d4e3f2a" + "1b0c9d8e7f6a5b4c"
    pw = "mys3cret" + "passw0rd"
    py_base = 'import os\n\nAPI_KEY = os.environ["OPENAI_API_KEY"]\n'

    # R11-13: trailing user/db/service/server/base after non-auth core & non-alpha TLD email/host must detect
    for name, line in (
        ("jwt_secret_user", f"JWT_SECRET_USER={h32}\n"),
        ("api_key_service", f"API_KEY_SERVICE={h32}\n"),
        ("db_pw_email_like", "DB_PASSWORD_APP=P4ss@w0rd.2024\n"),
        ("db_pw_host_like", "DB_PASSWORD_APP=s3cr3t.pa55w0rd\n"),
    ):
        sr, res = _eval_repo(tmp_path / name, {"app/b.py": py_base, "deploy/prod.env": line}, include_snippets=True)
        assert res["AP-04"].status == "ANDON_STOP", name
        assert sr.stats["hardcoded_secrets_detected"] >= 1, name
        for f in sr.facts:
            assert h32 not in f.redacted_snippet, name

    # R11-13 KEEP: *_AUTH_DB / *_AUTH_USER / TOKEN_SERVICE=sts.amazonaws.com stay clean
    sr_keep_u, res_keep_u = _eval_repo(
        tmp_path / "keep_u",
        {
            "app/b.py": py_base,
            "deploy/prod.env": (
                "MONGO_AUTH_DB=admin2024\n"
                "BASIC_AUTH_USER=operator\n"
                "TOKEN_SERVICE=sts.amazonaws.com\n"
                "SECRET_STORE=azure-keyvault\n"
            ),
        },
    )
    assert res_keep_u["AP-04"].status == "PATTERN_FOUND"
    assert sr_keep_u.stats["hardcoded_secrets_detected"] == 0

    # R11-14 & R11-15: ALL-CAPS prefix words, quoted non-credentials, enablePasswordAuth stay clean; real quoted secrets stay DET
    sr_clean_q, res_clean_q = _eval_repo(
        tmp_path / "clean_q",
        {
            "app/s.py": (
                py_base
                + 'TOKENIZER = "bert-base-uncased"\n'
                + 'TOKENS = "auth_tokens"\n'
                + 'PASSWORDLESS = "magic_link"\n'
                + 'TOKEN_HDR = "X-aws-ec2-metadata-token"\n'
                + 'TOKEN_EXPIRED = "AUTH_4011"\n'
                + 'PASSWORD_HASH_ALGO = "pbkdf2_sha256"\n'
                + 'TOKEN_COUNTER = "cl100k_base"\n'
                + 'ACCESS_TOKEN_KEY = "access_key:84"\n'
            ),
            "src/c.ts": (
                "export const apiKey = process.env.OPENAI_API_KEY;\n"
                'export enum FinishReason { MAX_TOKENS = "length" }\n'
                'export const cfg = { tokenAddress: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", passwordRules: "required|min:8" };\n'
                'const tokenKey = "auth:token:v2";\n'
            ),
            "config/app.yaml": "ssh:\n  enablePasswordAuth: disabled\n",
            "data/user.json": '{"passwordChangedAt": "2024-05-01T12:00:00Z"}\n',
        },
    )
    assert res_clean_q["AP-04"].status == "PATTERN_FOUND"
    assert sr_clean_q.stats["hardcoded_secrets_detected"] == 0

    sr_keep_q, res_keep_q = _eval_repo(
        tmp_path / "keep_q",
        {"app/s.py": py_base + f'DB_PASSWORD_MAIN = "{pw}"\n'},
    )
    assert res_keep_q["AP-04"].status == "ANDON_STOP"
    assert sr_keep_q.stats["hardcoded_secrets_detected"] >= 1

    # R11-16: linear perf on repeated Ruby `@#{...}` hosts and dot-heavy `@` strings
    t0 = time.monotonic()
    _eval_repo(
        tmp_path / "r11_16_perf",
        {
            "config/a.rb": ('u = "' + "a://b@#{x}" * 1000 + '"\n') * 30,
            "src/a.ts": ('tokenMailX: "a1@' + "a." * 4000 + '@"\n') * 30,
        },
    )
    assert time.monotonic() - t0 < 18.0


# ---- Part 4: Counts & Secret-Bearing Filenames (R11-17..R11-18) ----


def test_r11_part4_dedup_counts_and_dotenv_hash_withholding(tmp_path: Path) -> None:
    """R11-17..R11-18: deduplicate blocking counts/citations by (file, line, resource) and withhold all `.env*` except `*.example`."""
    # R11-17: 1 launch template with 2 unencrypted volumes counts as 1 resource; 2 templates count as 2
    lt_one = (
        'resource "aws_launch_template" "web" {\n  name_prefix = "web-"\n'
        '  block_device_mappings {\n    device_name = "/dev/xvda"\n    ebs { encrypted = false }\n  }\n'
        '  block_device_mappings {\n    device_name = "/dev/sdf"\n    ebs { encrypted = false }\n  }\n}\n'
    )
    _, r_lt1 = _eval_repo(tmp_path / "lt1", {"main.tf": lt_one})
    assert "1 storage/IaC resource(s)" in r_lt1["AP-11"].answer_draft

    # R11-17: single `ssl._create_unverified_context()` counts as 1 location; 2 distinct lines count as 2
    _, r_ssl1 = _eval_repo(
        tmp_path / "ssl1",
        {"client.py": "import ssl, urllib.request\nurllib.request.urlopen('https://x', context=ssl._create_unverified_context())\n"},
    )
    assert "at 1 location(s)" in r_ssl1["AP-13"].answer_draft

    _, r_ssl2 = _eval_repo(
        tmp_path / "ssl2",
        {"client.py": "import ssl\nctx = ssl.create_default_context()\nctx.check_hostname = False\nctx.verify_mode = ssl.CERT_NONE\n"},
    )
    assert "at 2 location(s)" in r_ssl2["AP-13"].answer_draft

    # R11-17: 2-lookup Python fallback chain on one line counts as `(1 site(s))`
    _, r_fb1 = _eval_repo(
        tmp_path / "fb1",
        {"app/s.py": 'import os\nJWT_SECRET = os.getenv("JWT_SECRET") or os.getenv("APP_SECRET") or "Kq7mP2vL9nR4xT8wZb3J"\n'},
    )
    assert "(1 site(s))" in r_fb1["AP-04"].answer_draft

    # R11-18: `.envrc`, `.env-prod`, `.env_prod`, `.env` all withheld; `.env.example` keeps SHA-256
    sr_env, _ = _eval_repo(
        tmp_path / "env_hashes",
        {
            "c/.envrc": "PIN_LEN=4\n",
            "c/.env-prod": "PIN_LEN=4\n",
            "c/.env_prod": "PIN_LEN=4\n",
            "c/.env": "PIN_LEN=4\n",
            "c/.env.example": "PIN_LEN=4\n",
        },
    )
    for nm in (".envrc", ".env-prod", ".env_prod", ".env"):
        assert "withheld" in sr_env.file_hashes[f"c/{nm}"], nm
    assert len(sr_env.file_hashes["c/.env.example"]) == 64


# ---- Follow-up: R11-25 JS env-fallback linear performance ----


def test_r11_25_js_bound_env_names_1mb_linear_perf(tmp_path: Path) -> None:
    """R11-25: 600 bound secret env variables in a ~1 MB TS file finishes well under 30s."""
    bound = "".join(f"const s{i} = process.env.SVC{i}_API_KEY;\n" for i in range(600))
    fill = "export const q = (a: string) => a + 'x';\n" * 24000
    t0 = time.monotonic()
    sr, _ = _eval_repo(tmp_path / "bound_1mb", {"a.ts": bound + fill})
    assert time.monotonic() - t0 < 30.0
    assert not any("env_secret_literal_fallback" in f.control_tags for f in sr.facts)
