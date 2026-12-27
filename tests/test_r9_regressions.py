"""Round 9 regression tests covering public wording, CLI, Terraform, secret detection, and app-code analyzers."""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

import pytest

from aegis_prep.cli import main as cli_main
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


# ---- Part 1: R9-1 & R9-2 ----


def test_r9_1_non_prod_only_evidence_stops_scoped_to_production_paths(tmp_path: Path) -> None:
    """R9-1: Missing-evidence stop sentences are scoped to production paths, not the whole repository."""
    unscoped = (
        "in the repository",
        "across the repository",
        "in the codebase",
        "in IaC files",
        "found in Terraform.",
        "evidence was found.",
        "SDKs were found.",
        "in application source files.",
        "in application source code.",
        "blocks were found",
    )
    fastmcp = (
        "from mcp.server.fastmcp import FastMCP\n"
        "from mcp.types import ToolAnnotations\n"
        'mcp = FastMCP("demo")\n'
        "@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False))\n"
        "def lookup(order_id: str) -> str:\n"
        "    return order_id\n"
    )
    docker_ok = 'FROM python:3.12.4-slim\nRUN useradd -m app\nUSER app\nCMD ["python", "-m", "app"]\n'
    tf_ok = (
        'resource "aws_kms_key" "k" {\n  enable_key_rotation = true\n}\n'
        'resource "aws_cloudwatch_log_group" "g" {\n  name = "g"\n  retention_in_days = 90\n}\n'
    )
    _, res = _eval_repo(
        tmp_path,
        {
            "src/app.py": "def main():\n    return 1\n",
            "tests/server.py": fastmcp,
            "examples/Dockerfile": docker_ok,
            "examples/main.tf": tf_ok,
        },
    )
    for qid in ("AP-02", "AP-03", "AP-04", "AP-07", "AP-08", "AP-11", "AP-12", "AP-13", "AP-14", "AP-17", "AP-18", "AP-20", "AP-21", "AP-22", "AP-25", "AP-26"):
        q = res[qid]
        assert q.status == "ANDON_STOP", f"{qid} unexpectedly {q.status}"
        assert "production paths" in q.answer_draft, f"{qid}: {q.answer_draft}"
        for bad in unscoped:
            assert bad not in q.answer_draft, f"{qid} contained unscoped phrase {bad!r}: {q.answer_draft}"


def test_r9_1_keep_production_evidence_still_matches(tmp_path: Path) -> None:
    """R9-1 KEEP: Evidence in production paths continues to produce PATTERN_FOUND."""
    fastmcp = (
        "from mcp.server.fastmcp import FastMCP\n"
        "from mcp.types import ToolAnnotations\n"
        'mcp = FastMCP("demo")\n'
        "@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False))\n"
        "def lookup(order_id: str) -> str:\n"
        "    return order_id\n"
    )
    docker_ok = 'FROM python:3.12.4-slim\nRUN useradd -m app\nUSER app\nCMD ["python", "-m", "app"]\n'
    _, res = _eval_repo(
        tmp_path,
        {
            "src/server.py": fastmcp,
            "Dockerfile": docker_ok,
        },
    )
    assert res["AP-07"].status == "PATTERN_FOUND"
    assert res["AP-08"].status == "PATTERN_FOUND"
    assert res["AP-17"].status == "PATTERN_FOUND"
    assert res["AP-18"].status == "PATTERN_FOUND"


@pytest.mark.skipif(sys.platform == "win32" or (hasattr(os, "geteuid") and os.geteuid() == 0), reason="POSIX chmod 000 requires non-root POSIX")
def test_r9_2_unreadable_repo_root_exits_3_and_unreadable_subdir_exits_0(tmp_path: Path) -> None:
    """R9-2: Unreadable --repo root exits 3 without writing files; unreadable subdir exits 0 and halts AP-04."""
    root_locked = tmp_path / "locked_root"
    (root_locked / "src").mkdir(parents=True)
    (root_locked / "src" / "a.py").write_text("x = 1\n", encoding="utf-8")
    out_locked = tmp_path / "out_locked"
    os.chmod(root_locked, 0)
    try:
        rc = cli_main(["scan", "--repo", str(root_locked), "--out", str(out_locked)])
    finally:
        os.chmod(root_locked, stat.S_IRWXU)
    assert rc == 3
    assert not (out_locked / "scan_facts.json").exists()
    assert not (out_locked / "evidence_room_report.html").exists()

    # KEEP: readable root with an unreadable subdirectory still exits 0 and halts AP-04
    sub_locked = tmp_path / "sub_locked"
    (sub_locked / "src").mkdir(parents=True)
    (sub_locked / "src" / "a.py").write_text("import os\nK = os.environ['API_KEY']\n", encoding="utf-8")
    (sub_locked / "locked").mkdir()
    (sub_locked / "locked" / "x.py").write_text("y = 2\n", encoding="utf-8")
    out_sub = tmp_path / "out_sub"
    os.chmod(sub_locked / "locked", 0)
    try:
        rc2 = cli_main(["scan", "--repo", str(sub_locked), "--out", str(out_sub)])
    finally:
        os.chmod(sub_locked / "locked", stat.S_IRWXU)
    assert rc2 == 0
    assert (out_sub / "scan_facts.json").exists()


# ---- Part 2: R9-4..R9-9 (Terraform) ----


def test_r9_4_s3_foreach_and_unmatched_bucket_expressions(tmp_path: Path) -> None:
    """R9-4: for_each=aws_s3_bucket.<N> + each.value.id matches; unmatchable local/var refs halt neutrally."""
    s3_foreach = (
        'resource "aws_kms_key" "s3" {\n  enable_key_rotation = true\n}\n'
        'resource "aws_s3_bucket" "this" {\n  for_each = toset(["raw", "logs"])\n  bucket = "acme-${each.key}"\n}\n'
        'resource "aws_s3_bucket_server_side_encryption_configuration" "this" {\n'
        '  for_each = aws_s3_bucket.this\n  bucket = each.value.id\n'
        '  rule {\n    apply_server_side_encryption_by_default {\n'
        '      sse_algorithm = "aws:kms"\n      kms_master_key_id = aws_kms_key.s3.arn\n    }\n  }\n}\n'
        'resource "aws_s3_bucket_versioning" "this" {\n'
        '  for_each = aws_s3_bucket.this\n  bucket = each.value.id\n'
        '  versioning_configuration {\n    status = "Enabled"\n  }\n}\n'
        'resource "aws_s3_bucket_public_access_block" "this" {\n'
        '  for_each = aws_s3_bucket.this\n  bucket = each.value.id\n'
        '  block_public_acls = true\n  block_public_policy = true\n  ignore_public_acls = true\n  restrict_public_buckets = true\n}\n'
    )
    _, res = _eval_repo(tmp_path / "fe", {"s3.tf": s3_foreach})
    assert res["AP-11"].status == "PATTERN_FOUND"
    assert res["AP-14"].status == "PATTERN_FOUND"
    assert res["AP-26"].status == "PATTERN_FOUND"

    s3_local = (
        'locals { bucket_id = aws_s3_bucket.data.id }\n'
        'resource "aws_s3_bucket" "data" { bucket = "acme-data" }\n'
        'resource "aws_s3_bucket_server_side_encryption_configuration" "data" {\n'
        '  bucket = local.bucket_id\n  rule { apply_server_side_encryption_by_default { sse_algorithm = "aws:kms" } }\n}\n'
        'resource "aws_s3_bucket_versioning" "data" {\n'
        '  bucket = local.bucket_id\n  versioning_configuration { status = "Enabled" }\n}\n'
    )
    _, res_loc = _eval_repo(tmp_path / "loc", {"s3.tf": s3_local})
    assert res_loc["AP-11"].status == "ANDON_STOP"
    assert "could not be matched" in res_loc["AP-11"].answer_draft
    assert "no KMS encryption configuration in Terraform" not in res_loc["AP-11"].answer_draft
    assert res_loc["AP-26"].status == "ANDON_STOP"
    assert "could not be matched" in res_loc["AP-26"].answer_draft
    assert "0 of 1" not in res_loc["AP-26"].answer_draft

    # KEEP bare bucket
    _, res_bare = _eval_repo(tmp_path / "bare", {"s3.tf": 'resource "aws_s3_bucket" "data" { bucket = "acme-data" }\n'})
    assert res_bare["AP-11"].status == "ANDON_STOP"
    assert "no KMS encryption configuration in Terraform" in res_bare["AP-11"].answer_draft


def test_r9_5_and_r9_8_multiline_module_args_open_world_cidr_and_helm_ingress(tmp_path: Path) -> None:
    """R9-5 & R9-8: Multiline SG rules & non-egress open-world CIDRs halt AP-20; Helm ingress & egress CIDRs pass."""
    sg_ok = (
        'resource "aws_security_group" "app" {\n  name = "app"\n  vpc_id = var.vpc_id\n'
        '  ingress {\n    from_port = 443\n    to_port = 443\n    protocol = "tcp"\n    cidr_blocks = ["10.0.0.0/8"]\n  }\n}\n'
    )
    mod_multi = (
        'module "bastion" {\n  source = "git::https://github.com/acme/terraform-modules.git//bastion?ref=v1.4.0"\n'
        '  rules = [\n    {\n      from_port = 22\n      to_port = 22\n      protocol = "tcp"\n      cidr_blocks = ["0.0.0.0/0"]\n    },\n  ]\n}\n'
    )
    _, res_multi = _eval_repo(tmp_path / "multi", {"sg.tf": sg_ok, "bastion.tf": mod_multi})
    assert res_multi["AP-20"].status == "ANDON_STOP"

    mod_allowed = (
        'module "db" {\n  source = "cloudposse/rds/aws"\n  allowed_cidr_blocks = ["0.0.0.0/0"]\n  database_port = 5432\n}\n'
    )
    _, res_world = _eval_repo(tmp_path / "world", {"sg.tf": sg_ok, "db.tf": mod_allowed})
    assert res_world["AP-20"].status == "ANDON_STOP"
    assert "0.0.0.0/0" in res_world["AP-20"].answer_draft
    assert "allowed_cidr_blocks" in res_world["AP-20"].answer_draft

    # KEEP egress world CIDR and Helm ingress map/list
    mod_egress = 'module "w" {\n  source = "./m"\n  egress_cidr_blocks = ["0.0.0.0/0"]\n}\n'
    _, res_eg = _eval_repo(tmp_path / "eg", {"sg.tf": sg_ok, "w.tf": mod_egress})
    assert res_eg["AP-20"].status == "PATTERN_FOUND"

    mod_helm = (
        'module "grafana" {\n  source = "./modules/grafana"\n'
        '  ingress = {\n    enabled = true\n    host = "grafana.internal.example.com"\n  }\n}\n'
    )
    _, res_helm = _eval_repo(tmp_path / "helm", {"sg.tf": sg_ok, "apps.tf": mod_helm})
    assert res_helm["AP-20"].status == "PATTERN_FOUND"


def test_r9_6_and_r9_7_terraform_linear_perf(tmp_path: Path) -> None:
    """R9-6 & R9-7: Unclosed CloudFront dynamic blocks and many values=[ with one late ] run in linear time."""
    import time

    cf_body = 'resource "aws_cloudfront_distribution" "cdn" {\n  enabled = true\n' + '  dynamic "ordered_cache_behavior" {\n' * 4000
    t0 = time.monotonic()
    _eval_repo(tmp_path / "cf", {"cdn.tf": cf_body})
    assert time.monotonic() - t0 < 15.0

    val_body = (
        'data "aws_iam_policy_document" "p" {\n  statement {\n    effect = "Deny"\n    condition {\n'
        '      test = "Bool"\n      variable = "aws:SecureTransport"\n'
        + "      values = [\n" * 16000
        + '      "true"]\n    }\n  }\n}\n'
    )
    t1 = time.monotonic()
    _eval_repo(tmp_path / "vals", {"main.tf": val_body})
    assert time.monotonic() - t1 < 15.0


def test_r9_9_gwlb_foreach_and_unresolved_lb_type(tmp_path: Path) -> None:
    """R9-9: for_each=aws_lb.<N> resolves GWLB; unresolved LB type halts neutrally without claiming plaintext HTTP."""
    gwlb = (
        'resource "aws_lb" "gwlb" {\n  for_each = var.azs\n  load_balancer_type = "gateway"\n}\n'
        'resource "aws_lb_listener" "ins" {\n  for_each = aws_lb.gwlb\n  load_balancer_arn = each.value.arn\n'
        '  default_action { type = "forward" target_group_arn = var.tg }\n}\n'
    )
    _, res_gw = _eval_repo(tmp_path / "gw", {"gw.tf": gwlb})
    assert res_gw["AP-13"].status == "ANDON_STOP"
    assert "plaintext HTTP" not in res_gw["AP-13"].answer_draft

    unres_lb = (
        'resource "aws_lb_listener" "x" {\n  load_balancer_arn = var.lb_arn\n'
        '  default_action { type = "forward" target_group_arn = var.tg }\n}\n'
    )
    _, res_un = _eval_repo(tmp_path / "unres", {"lb.tf": unres_lb})
    assert res_un["AP-13"].status == "ANDON_STOP"
    assert "load balancer type could not be resolved" in res_un["AP-13"].answer_draft
    assert "plaintext HTTP" not in res_un["AP-13"].answer_draft


# ---- Part 3: R9-12..R9-18 (Secrets & Redaction) ----


def test_r9_12_secret_keys_detected_and_51_metadata_words_exempt(tmp_path: Path) -> None:
    """R9-12: JWT_SECRET_KEY, API_KEY_OPENAI, DB_PASSWORD_MAIN etc. are detected; 51 metadata last-words stay clean."""
    py_env = 'import os\nK = os.environ["OPENAI_API_KEY"]\n'
    hex64 = "4b1d9e0c7a2f5b8e3c6d9a0f1e4b7c2d5a8f3e6b9c0d1a4e7f2b5c8d3a6e9f0b"
    for idx, (fname, line) in enumerate(
        (
            ("app/s.py", py_env + f'app_cfg = {{}}\napp_cfg["JWT_SECRET_KEY"] = "{hex64}"\n'),
            ("deploy/a.conf", f"API_KEY_OPENAI={hex64[:32]}\n"),
            ("deploy/b.conf", "DB_PASSWORD_MAIN=mys3cretpassw0rd\n"),
            ("deploy/c.conf", f"SECURITY_PASSWORD_SALT={hex64[:32]}\n"),
            ("app/d.py", py_env + 'JWT_SECRET_KEY = "super-secret-jwt"\n'),
        )
    ):
        files = {"app/main.py": py_env, fname: line}
        scan, res = _eval_repo(tmp_path / f"det_{idx}", files, include_snippets=True)
        assert res["AP-04"].status == "ANDON_STOP", f"case {idx} missed"
        assert scan.stats["hardcoded_secrets_detected"] >= 1

    # KEEP metadata keys
    _, res_meta = _eval_repo(
        tmp_path / "meta",
        {
            "app/main.py": py_env + 'ALGORITHM = "HS256"\nACCESS_TOKEN_EXPIRE_MINUTES = 30\nTOKEN_TYPE = "bearer"\n',
            "deploy/a.conf": "API_KEY_HEADER=X-API-Key\nSECRET_KEY_FILE=/run/secrets/app_key\nAPI_KEY_ENABLED=true\n",
        },
    )
    assert res_meta["AP-04"].status == "PATTERN_FOUND"


def test_r9_13_semver_exemption_only_in_dependency_manifests(tmp_path: Path) -> None:
    """R9-13: Digit-only passwords and UUIDs are detected outside dependency manifests; pyproject/package.json stay clean."""
    py_env = 'import os\nK = os.environ["OPENAI_API_KEY"]\n'
    for idx, files in enumerate(
        (
            {"app/settings.py": py_env + 'ADMIN_PASSWORD = "12345678"\n'},
            {"app/main.py": py_env, "config/app.json": '{"password": "12345678"}\n'},
            {"app/settings.py": py_env + 'BILLING_API_KEY = "31415926-e29b-41d4-a716-446655440000"\n'},
            {"app/settings.py": py_env + 'DB_PASSWORD = "2024-Summer-Passw0rd"\n'},
        )
    ):
        _, res = _eval_repo(tmp_path / f"sem_{idx}", files)
        assert res["AP-04"].status == "ANDON_STOP", f"sem case {idx} missed"

    # KEEP manifest semver ranges
    _, res_ok = _eval_repo(
        tmp_path / "sem_ok",
        {
            "app/main.py": py_env,
            "pyproject.toml": '[tool.poetry.dependencies]\ndjango-rest-authtoken = "^2.1.0"\n',
            "package.json": '{"dependencies": {"jsonwebtoken": "^9.0.2"}}\n',
        },
    )
    assert res_ok["AP-04"].status == "PATTERN_FOUND"


def test_r9_14_chained_env_fallbacks_detected_and_masked_in_snippets(tmp_path: Path) -> None:
    """R9-14: Cast/method-chained JS/TS and Python env fallbacks halt AP-04 and never leak in snippets."""
    lit = "Kq7mP2vL9nR4xT8wZb3J"
    py_env = 'import os\nK = os.environ["OPENAI_API_KEY"]\n'
    js_env = "const apiKey = process.env.OPENAI_API_KEY;\n"
    for idx, files in enumerate(
        (
            {"src/c.ts": js_env + f'export const s = (process.env.JWT_SECRET as string) || "{lit}";\n'},
            {"src/c.ts": js_env + f'export const s = process.env.JWT_SECRET?.trim() || "{lit}";\n'},
            {"app/s.py": py_env + f'JWT_SECRET = os.environ.get("JWT_SECRET", "").strip() or "{lit}"\n'},
            {"app/s.py": py_env + f'JWT_SECRET = (os.getenv("JWT_SECRET") or "").strip() or "{lit}"\n'},
        )
    ):
        scan, res = _eval_repo(tmp_path / f"fb_{idx}", files, include_snippets=True)
        assert res["AP-04"].status == "ANDON_STOP", f"fb case {idx} missed"
        for f in scan.facts:
            assert lit not in (f.redacted_snippet or "")
            assert lit not in f.summary

    # KEEP clean expressions
    _, res_clean = _eval_repo(
        tmp_path / "fb_clean",
        {
            "app/s.py": py_env + 'import secrets\nJWT_SECRET = os.environ.get("JWT_SECRET") or secrets.token_hex(32)\n',
            "src/c.ts": js_env + 'export const port = (process.env.PORT as string) || "3000";\n',
        },
    )
    assert res_clean["AP-04"].status == "PATTERN_FOUND"


def test_r9_15_r9_17_dsn_fallback_perf_templated_hosts_and_port_placeholders(tmp_path: Path) -> None:
    """R9-15 & R9-17: Fallback DSN caches @ checks linearly, detects slash/qmark passwords before templated hosts, and skips port placeholders."""
    import time

    py_env = 'import os\nK = os.environ["OPENAI_API_KEY"]\n'
    slash_pw = "Ab3/dEf9Gh2JkL5mN8pQ"
    q_pw = "Pr0d?IadkhtW3cc50jFCs50"
    for idx, files in enumerate(
        (
            {"app/db.py": py_env + f'URL = "postgresql://app:{slash_pw}@%s:5432/app" % HOST\n'},
            {"app/db.py": py_env + f'URL = "postgresql://app:{slash_pw}@{{}}:5432/app".format(HOST)\n'},
            {"src/db.ts": f'const k = process.env.OPENAI_API_KEY;\nexport const u = `postgres://app:{q_pw}@${{process.env["DB_HOST"]}}:5432/app`;\n'},
        )
    ):
        scan, res = _eval_repo(tmp_path / f"dsn_{idx}", files, include_snippets=True)
        assert res["AP-04"].status == "ANDON_STOP", f"dsn case {idx} missed"
        for f in scan.facts:
            assert slash_pw not in (f.redacted_snippet or "")
            assert q_pw not in (f.redacted_snippet or "")

    _, res_me = _eval_repo(
        tmp_path / "dsn_me",
        {"app/u.py": py_env + 'ME = "http://%s:%d/users/@me" % (H, P)\nME2 = "http://{}:{}/api/v1/users/@me".format(H, P)\n'},
    )
    assert res_me["AP-04"].status == "PATTERN_FOUND"

    # R9-15 perf (<15s margin for Windows CI)
    line = "a://" * 4396 + "/" + ("@" + "a" * 300) * 8
    t0 = time.monotonic()
    _eval_repo(tmp_path / "perf_dsn", {"app/main.py": py_env, "data/urls.conf": "\n".join([line] * 30) + "\n"})
    assert time.monotonic() - t0 < 15.0


def test_r9_16_client_exposed_env_vars_not_counted_as_secret_loading(tmp_path: Path) -> None:
    """R9-16: VITE_* / NEXT_PUBLIC_* alone halts AP-04 with 'browser bundle'; with a server env var it passes."""
    scan_v, res_v = _eval_repo(
        tmp_path / "vite",
        {"src/llm.ts": "export const k = import.meta.env.VITE_OPENAI_API_KEY;\n"},
    )
    assert res_v["AP-04"].status == "ANDON_STOP"
    assert scan_v.stats["hardcoded_secrets_detected"] == 0
    assert "browser bundle" in res_v["AP-04"].answer_draft

    _, res_mix = _eval_repo(
        tmp_path / "mix",
        {"src/llm.ts": "const a = process.env.OPENAI_API_KEY;\nexport const m = import.meta.env.VITE_MAPS_API_KEY;\n"},
    )
    assert res_mix["AP-04"].status == "PATTERN_FOUND"


def test_r9_18_hyphen_slash_compound_help_messages_stay_clean(tmp_path: Path) -> None:
    """R9-18: Help phrases with base64-encoded, HMAC-SHA256, OAuth2/OIDC, PKCS#8, AES-256-GCM stay clean."""
    js_env = "const apiKey = process.env.OPENAI_API_KEY;\n"
    _, res = _eval_repo(
        tmp_path / "msg",
        {
            "src/help.ts": js_env
            + 'export const h = {\n'
            + '  secret: "Must be a base64-encoded string",\n'
            + '  webhookSecret: "HMAC-SHA256 signing secret for webhooks",\n'
            + '  apiKey: "Create an OAuth2/OIDC client first",\n'
            + '  privateKey: "Paste your PKCS#8 private key here",\n'
            + '  passphrase: "Used to derive an AES-256-GCM key",\n'
            + '};\n'
        },
    )
    assert res["AP-04"].status == "PATTERN_FOUND"


# ---- Part 4: R9-19..R9-28 (Application Code) ----


def test_r9_19_init_chat_model_no_crash_and_analysis_exception_halts_ap13(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """R9-19: init_chat_model('gpt-4o') without literal model_provider does not crash; unexpected analyzer exception halts AP-13 with deduped count 1."""
    main_py = (
        "import os\nimport jwt\nimport requests\n"
        "from fastapi import Depends, FastAPI\n"
        "from fastapi.security import HTTPBearer\n"
        "from starlette.middleware.httpsredirect import HTTPSRedirectMiddleware\n"
        "from langchain.chat_models import init_chat_model\n"
        "app = FastAPI()\napp.add_middleware(HTTPSRedirectMiddleware)\n"
        "bearer = HTTPBearer()\nAPI_KEY = os.environ['UPSTREAM_API_KEY']\n"
        "llm = init_chat_model('gpt-4o', temperature=0)\n"
        "def upstream(p): return requests.get('https://billing.internal' + p, verify=False)\n"
        "ADMIN_TOKEN = os.getenv('ADMIN_TOKEN', 'admin-dev-token-7781')\n"
    )
    _, res = _eval_repo(tmp_path / "icm", {"main.py": main_py})
    assert res["AP-13"].status == "ANDON_STOP"
    assert "certificate verification is disabled" in res["AP-13"].answer_draft
    assert res["AP-04"].status == "ANDON_STOP"
    assert "literal default" in res["AP-04"].answer_draft
    assert "failed" not in res["AP-04"].answer_draft

    # Monkeypatch an unexpected analyzer exception on one file and assert AP-13 halts with count 1 and "failed parsing or analysis"
    import aegis_prep.extractor as ext_mod

    orig_impl = ext_mod._analyze_python_file_impl

    def _boom(rel_path, *args, **kwargs):
        if rel_path == "bad.py":
            raise RuntimeError("simulated analyzer crash")
        return orig_impl(rel_path, *args, **kwargs)

    monkeypatch.setattr(ext_mod, "_analyze_python_file_impl", _boom)
    _, res_err = _eval_repo(
        tmp_path / "boom",
        {
            "good.py": (
                "from fastapi import FastAPI\n"
                "from starlette.middleware.httpsredirect import HTTPSRedirectMiddleware\n"
                "app = FastAPI()\napp.add_middleware(HTTPSRedirectMiddleware)\n"
            ),
            "bad.py": "x = 1\n",
        },
    )
    assert res_err["AP-13"].status == "ANDON_STOP"
    assert "1 production file(s) failed parsing or analysis" in res_err["AP-13"].answer_draft
    assert "2 " not in res_err["AP-13"].answer_draft


def test_r9_20_and_r9_21_nested_template_literals_and_unclosed_perf(tmp_path: Path) -> None:
    """R9-20 & R9-21: Nested template literals keep JS masker in sync; unclosed backticks and /* stay linear (<15s)."""
    import time

    ts_nested = (
        "import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';\n"
        "import { z } from 'zod';\n"
        "const server = new McpServer({ name: 'n', version: '1.0.0' });\n"
        "server.registerTool('ok', { inputSchema: { f: z.string() }, annotations: { readOnlyHint: true } }, async () => ({ content: [] }));\n"
        "const render = (items: string[]) => `<ul>${items.map((i) => `<li>${i}</li>`).join('')}</ul>`;\n"
        "server.registerTool('bare1', { description: 'b1' }, async () => ({ content: [] }));\n"
        "server.registerTool('bare2', { description: 'b2' }, async () => ({ content: [] }));\n"
    )
    _, res = _eval_repo(tmp_path / "tpl", {"src/index.ts": ts_nested})
    assert res["AP-07"].status == "ANDON_STOP"
    assert "1 of 3" in res["AP-07"].answer_draft
    assert res["AP-08"].status == "ANDON_STOP"
    assert "1 of 3" in res["AP-08"].answer_draft

    t0 = time.monotonic()
    _eval_repo(tmp_path / "perf_bt", {"src/a.ts": "export const x = 1;\n` " + "\\` a " * 8000 + "\n"})
    assert time.monotonic() - t0 < 15.0

    t1 = time.monotonic()
    _eval_repo(tmp_path / "perf_bc", {"src/a.ts": "export const x = 1;\n" + "/* a\n" * 80000})
    assert time.monotonic() - t1 < 15.0


def test_r9_22_and_r9_25_py_mcp_tool_list_scoping_and_schema_required_lists(tmp_path: Path) -> None:
    """R9-22 & R9-25: Module/self/copied tool lists concatenated or extended halt; schema required [*COMMON] does not false-halt."""
    t1 = "types.Tool(name='get', description='Get', inputSchema={'type': 'object', 'properties': {'k': {'type': 'string'}}, 'required': ['k']}, annotations=types.ToolAnnotations(readOnlyHint=True))"
    s01 = (
        "import mcp.types as types\nfrom mcp.server.lowlevel import Server\n"
        f"server = Server('kv')\nTOOLS = [{t1}]\n"
        "@server.list_tools()\nasync def handle_list_tools():\n    return TOOLS + load_plugins()\n"
    )
    _, res_s01 = _eval_repo(tmp_path / "s01", {"server.py": s01})
    assert res_s01["AP-08"].status == "ANDON_STOP"
    assert "could not be fully resolved" in res_s01["AP-08"].answer_draft

    y01 = (
        "import mcp.types as types\nfrom mcp.server.lowlevel import Server\n"
        "server = Server('kv')\nCOMMON = ['tenant']\n"
        "@server.list_tools()\nasync def list_tools():\n    return [\n"
        "        types.Tool(name='get', description='G', inputSchema={'type': 'object', 'properties': {'k': {'type': 'string'}}, 'required': [*COMMON, 'k']}, annotations=types.ToolAnnotations(readOnlyHint=True)),\n"
        "        types.Tool(name='put', description='P', inputSchema={'type': 'object', 'properties': {'k': {'type': 'string'}}, 'required': COMMON + ['k']}, annotations=types.ToolAnnotations(destructiveHint=False)),\n"
        "    ]\n"
    )
    _, res_y01 = _eval_repo(tmp_path / "y01", {"server.py": y01})
    assert res_y01["AP-07"].status == "PATTERN_FOUND"
    assert res_y01["AP-08"].status == "PATTERN_FOUND"


def test_r9_23_and_r9_24_ts_standalone_shared_schema_and_nosemi_after_map(tmp_path: Path) -> None:
    """R9-23 & R9-24: Standalone tool with shared.inputSchema is counted (1 of 2); no-semicolon registerTool after .map()/for passes (2 of 2)."""
    _, res_23 = _eval_repo(
        tmp_path / "r23",
        {
            "src/tools/wipe.ts": (
                "import { Tool } from '@modelcontextprotocol/sdk/types.js';\n"
                "import { shared } from './shared.js';\n"
                "export const wipeTool: Tool = { name: 'wipe', description: 'W', inputSchema: shared.inputSchema };\n"
            ),
            "src/tools/get.ts": (
                "import { Tool } from '@modelcontextprotocol/sdk/types.js';\n"
                "export const getTool: Tool = { name: 'get', description: 'G', inputSchema: { type: 'object', properties: { k: { type: 'string' } } }, annotations: { readOnlyHint: true } };\n"
            ),
        },
    )
    assert res_23["AP-08"].status == "ANDON_STOP"
    assert "1 of 2" in res_23["AP-08"].answer_draft
    assert "1 of 1" not in res_23["AP-07"].answer_draft

    ts_nosemi = (
        "import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js'\n"
        "import { z } from 'zod'\n"
        "enum ToolName { LIST = 'list', GET = 'get' }\n"
        "const server = new McpServer({ name: 'n', version: '1.0.0' })\n"
        "const roots = (process.env.ROOTS ?? '').split(',').map((d) => d.trim())\n\n"
        "server.registerTool(ToolName.LIST, { inputSchema: { q: z.string() }, annotations: { readOnlyHint: true } }, async () => ({ content: [] }))\n"
        "server.registerTool(ToolName.GET, { inputSchema: { q: z.string() }, annotations: { readOnlyHint: true } }, async () => ({ content: [] }))\n"
    )
    _, res_24 = _eval_repo(tmp_path / "r24", {"src/index.ts": ts_nosemi})
    assert res_24["AP-07"].status == "PATTERN_FOUND"
    assert "2 of 2" in res_24["AP-07"].answer_draft
    assert res_24["AP-08"].status == "PATTERN_FOUND"


def test_r9_26_r9_27_r9_28_talisman_init_app_env_scoping_and_js_line_numbers(tmp_path: Path) -> None:
    """R9-26, R9-27, R9-28: Cross-file/attr/chained Talisman init_app; local/for/comp/lambda shadowing & closure env inheritance; strict \\n JS line numbers."""
    _, res_t = _eval_repo(
        tmp_path / "talisman",
        {
            "myapp/extensions.py": "from flask_talisman import Talisman\ntalisman = Talisman()\n",
            "myapp/__init__.py": "from flask import Flask\nfrom .extensions import talisman\ndef create_app():\n    app = Flask(__name__)\n    talisman.init_app(app, force_https=False)\n    return app\n",
        },
    )
    assert res_t["AP-13"].status == "ANDON_STOP"

    _, res_sh = _eval_repo(
        tmp_path / "shadow",
        {
            "app.py": (
                "import os\napi_key = os.getenv('SERVICE_API_KEY')\n"
                "def describe(row):\n    api_key = row.get('label')\n    return api_key if api_key else 'unnamed'\n"
                "fmt = lambda api_key: api_key if api_key else 'none'\n"
            )
        },
    )
    assert res_sh["AP-04"].status == "PATTERN_FOUND"

    _, res_cl = _eval_repo(
        tmp_path / "closure",
        {
            "app.py": (
                "import os\ndef make_client():\n    secret = os.getenv('CLIENT_SECRET')\n"
                "    def header():\n        return secret if secret else 's3cr3t-dev-fallback'\n    return header\n"
            )
        },
    )
    assert res_cl["AP-04"].status == "ANDON_STOP"
    assert "literal default" in res_cl["AP-04"].answer_draft

    js_ff = (
        "import helmet from 'helmet';\n"
        "import https from 'node:https';\n"
        "import express from 'express';\n"
        "\x0c\n"
        "const app = express();\n"
        "app.use(helmet({ hsts: false }));\n"
        "const agent = new https.Agent({ rejectUnauthorized: false });\n"
    )
    scan_ff, _ = _eval_repo(tmp_path / "ff", {"src/server.ts": js_ff})
    got = {}
    for f in scan_ff.facts:
        if "tls_middleware_disabled" in f.control_tags:
            got["helmet"] = f.line_start
        if "tls_verification_disabled" in f.control_tags:
            got["tls"] = f.line_start
    assert got == {"helmet": 6, "tls": 7}
