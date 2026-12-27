"""Unit tests ensuring zero secret leakage in redactor."""

from __future__ import annotations

import pytest

from aegis_prep.redactor import REDACTED_TOKEN, detect_secret_matches, redact_text


@pytest.mark.parametrize(
    ("raw_line", "forbidden_substring"),
    [
        ('OPENAI_KEY = "' + "sk-proj-" + 'abc1234567890XYZ9876543210"', "sk-proj-" + "abc1234567890XYZ9876543210"),
        ('ANTHROPIC_KEY = "' + "sk-ant-" + 'api03-abcdefghijklmnopqrstuvwx"', "sk-ant-" + "api03-abcdefghijklmnopqrstuvwx"),
        ('GOOGLE_KEY = "' + "AIza" + 'SyD-9a8b7c6d5e4f3g2h1i0jklmnopqrstuv"', "AIza" + "SyD-9a8b7c6d5e4f3g2h1i0jklmnopqrstuv"),
        ('AWS_ID = "' + "AKIA" + 'IOSFODNN7EXAMPLE"', "AKIA" + "IOSFODNN7EXAMPLE"),
        ('GH_TOKEN = "' + "ghp_" + '1234567890abcdefghijklmnopqrstuvwxyz"', "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz"),
        ('STRIPE = "' + "sk_live_" + '51H7x9y2z3a4b5c6d7e8f9g0h"', "sk_live_" + "51H7x9y2z3a4b5c6d7e8f9g0h"),
        (
            'DB_URL = "postgresql://admin:Sup3rS3cretP@ss@db.internal:5432/prod"',
            "Sup3rS3cretP@ss",
        ),
        (
            'Authorization: Bearer ' + "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0." + "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
            "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        ),
        ('jwt_secret = "hardcoded_production_signing_key_99"', "hardcoded_production_signing_key_99"),
        ("DB_PASSWORD=MyPlaintextEnvPassword123", "MyPlaintextEnvPassword123"),
    ],
)
def test_redact_text_masks_all_secret_patterns(raw_line: str, forbidden_substring: str) -> None:
    redacted, count = redact_text(raw_line)
    assert count >= 1
    assert REDACTED_TOKEN in redacted
    assert forbidden_substring not in redacted
    assert detect_secret_matches(raw_line)


def test_redact_multiline_pem_private_key() -> None:
    pem = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEA7VJTUt9Us8cKjMzEfYyjiWA4R4/M2bS1+fWIcPm1CtZZ\n"
        "-----END RSA PRIVATE KEY-----"
    )
    redacted, count = redact_text(pem)
    assert count >= 1
    assert "MIIEowIBAAKCAQEA7VJTUt9Us8cKjMzEfYyjiWA4R4" not in redacted
    assert REDACTED_TOKEN in redacted


def test_safe_placeholders_not_over_redacted() -> None:
    safe_code = (
        'api_key = os.environ.get("OPENAI_API_KEY")\n'
        'password = "your_password_here"\n'
        "OPENAI_API_KEY: fake-for-tests\n"
    )
    redacted, count = redact_text(safe_code)
    assert count == 0
    assert redacted == safe_code


@pytest.mark.parametrize(
    "safe_code_line",
    [
        "        openai_api_key=api_key,",
        "        include_tracing_api_key=include_tracing_api_key,",
        "        api_key=self.api_key,",
        "        api_key=self._options.api_key,",
        "    api_key = _resolve_default_codex_api_key(options)",
    ],
)
def test_python_kwarg_and_variable_assignments_not_falsely_flagged(safe_code_line: str) -> None:
    redacted, count = redact_text(safe_code_line)
    assert count == 0
    assert redacted == safe_code_line
    assert detect_secret_matches(safe_code_line) == []


@pytest.mark.parametrize(
    ("raw_line", "forbidden_substring"),
    [
        ('TAVILY_API_KEY = "' + "tvly-dev-" + '1234567890abcdefghij"', "tvly-dev-" + "1234567890abcdefghij"),
        ('GROQ_KEY = "' + "gsk_" + '1234567890abcdefghijklmnop"', "gsk_" + "1234567890abcdefghijklmnop"),
        ('XAI_KEY = "' + "xai-" + '1234567890abcdefghijklmnop"', "xai_"[:3] + "-1234567890abcdefghijklmnop"),
    ],
)
def test_additional_ai_provider_keys_redacted(raw_line: str, forbidden_substring: str) -> None:
    redacted, count = redact_text(raw_line)
    assert count >= 1
    assert REDACTED_TOKEN in redacted
    assert forbidden_substring not in redacted


def test_high_confidence_secret_matches_distinguish_real_keys_from_doc_examples() -> None:
    from aegis_prep.redactor import detect_high_confidence_secret_matches

    assert detect_high_confidence_secret_matches('key = "' + "sk-proj-" + 'abc1234567890XYZ9876543210"')
    assert detect_high_confidence_secret_matches('const x = "' + "AKIA" + 'IOSFODNN7EXAMPLE";')
    assert detect_high_confidence_secret_matches('export LANGCHAIN_API_KEY=replace_with_api_key_value') == []
    assert detect_high_confidence_secret_matches('["an unknown token", "Bearer nobody-token-0123456789"]') == []


def test_aws_presigned_url_security_token_redacted() -> None:
    cred_id = "ASIA" + "IOSFODNN7EXAMPLE"
    url = (
        "https://bucket.s3.amazonaws.com/doc.pdf"
        "?X-Amz-Security-Token=IQoJb3JpZ2luX2VjEC0aCXVzLWVhc3QtMSJHMEUCIQDummyTokenValue1234567890"
        f"&X-Amz-Credential={cred_id}%2F20240630"
        "&X-Amz-Signature=abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
    )
    redacted, count = redact_text(url)
    assert count >= 3
    assert "IQoJb3JpZ2luX2VjEC0aCXVzLWVhc3QtMSJHMEUCIQDummyTokenValue1234567890" not in redacted
    assert cred_id not in redacted
    assert "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789" not in redacted
    assert REDACTED_TOKEN in redacted


def test_s1_env_secrets_redacted_in_scan_html_and_json(tmp_path) -> None:
    """S1: .env-style secrets MUST be redacted before line-number prefixing so plaintext never leaks."""
    from aegis_prep.cli import run_scan

    secret_pw = "MyPlaintextEnvPassword123"
    secret_wh = "whsec_" + "abcdefghijklmnop"
    (tmp_path / "prod.env").write_text(
        f"# prod env\nDB_PASSWORD={secret_pw}\nSTRIPE_WEBHOOK_SECRET={secret_wh}\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    run_scan(tmp_path, None, out_dir, offline=True, include_snippets=True)

    facts_text = (out_dir / "scan_facts.json").read_text(encoding="utf-8")
    html_text = (out_dir / "evidence_room_report.html").read_text(encoding="utf-8")

    assert secret_pw not in facts_text
    assert secret_wh not in facts_text
    assert secret_pw not in html_text
    assert secret_wh not in html_text
    assert REDACTED_TOKEN in facts_text
    assert REDACTED_TOKEN in html_text


def test_s1_require_redaction_invariant_raises_on_zero_redactions() -> None:
    """R6-34: require_redaction invariant fails safe by withholding the snippet instead of crashing."""
    from aegis_prep.extractor import _FactCollector

    collector = _FactCollector()
    fact = collector.add(
        domain="iac_encryption_infra",
        prefix="SEC",
        control_tags=["hardcoded_secret_detected"],
        summary="No secret here",
        signal="risk",
        file_path="a.txt",
        line_start=1,
        line_end=1,
        file_sha256="0" * 64,
        lines=["plain_text = 1"],
        require_redaction=True,
    )
    assert "plain_text" not in fact.redacted_snippet
    assert fact.redacted_snippet.startswith("[snippet withheld:")
    assert fact.redactions_applied >= 1


def test_s2_pem_private_key_body_never_leaks_even_when_truncated(tmp_path) -> None:
    """S2: PEM key body lines MUST NEVER appear in scan outputs or truncated redact_text() results."""
    from aegis_prep.cli import run_scan

    body_lines = [
        "MIIEowIBAAKCAQEA7VJTUt9Us8cKjMzEfYyjiWA4R4M2bS1fWIcPm1CtZZ01",
        "MIIEowIBAAKCAQEA7VJTUt9Us8cKjMzEfYyjiWA4R4M2bS1fWIcPm1CtZZ02",
        "MIIEowIBAAKCAQEA7VJTUt9Us8cKjMzEfYyjiWA4R4M2bS1fWIcPm1CtZZ03",
        "MIIEowIBAAKCAQEA7VJTUt9Us8cKjMzEfYyjiWA4R4M2bS1fWIcPm1CtZZ04",
        "MIIEowIBAAKCAQEA7VJTUt9Us8cKjMzEfYyjiWA4R4M2bS1fWIcPm1CtZZ05",
    ]
    pem_full = (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        + "\n".join(body_lines)
        + "\n-----END RSA PRIVATE KEY-----\n"
    )
    (tmp_path / "server.key").write_text(pem_full, encoding="utf-8")
    out_dir = tmp_path / "out"
    run_scan(tmp_path, None, out_dir, offline=True, include_snippets=True)

    facts_text = (out_dir / "scan_facts.json").read_text(encoding="utf-8")
    html_text = (out_dir / "evidence_room_report.html").read_text(encoding="utf-8")
    for bl in body_lines:
        assert bl not in facts_text
        assert bl not in html_text
    assert "[PEM private key omitted]" in facts_text

    # Also verify redact_text() masks truncated PEM (BEGIN + base64 without END)
    truncated = "-----BEGIN RSA PRIVATE KEY-----\n" + "\n".join(body_lines[:3])
    redacted, count = redact_text(truncated)
    assert count >= 1
    for bl in body_lines[:3]:
        assert bl not in redacted


def test_p2_2_connection_string_placeholders_ignored_and_presigned_urls_separated(tmp_path) -> None:
    """P2-2: Connection string placeholders must not be flagged; presigned URLs are separate non-blocking facts."""
    from aegis_prep.extractor import scan_repository
    from aegis_prep.matcher import load_questions, match_questionnaire

    # 1. Placeholder connection strings (decided by password value, NOT host — R5-44) MUST NOT be treated as secrets
    placeholders = [
        'DB_URL = "postgresql://user:password@db.internal:5432/app"',
        'DB_URL = "postgresql://user:pass@db.internal:5432/app"',
        'DB_URL = "postgresql://postgres:postgres@localhost:5432/dev"',
        'DB_URL = "mongodb://alice:example@example.com:27017/test"',
    ]
    for sample in placeholders:
        assert detect_secret_matches(sample) == [], f"False secret match on placeholder: {sample}"
        redacted, cnt = redact_text(sample)
        assert cnt == 0, f"Unexpected redaction on placeholder: {sample}"
        assert redacted == sample

    # Real-looking password on localhost MUST be detected & redacted (R5-44)
    local_real = 'DB_URL = "postgresql://admin:RealLookingPass99@localhost:5432/dev"'
    assert "connection_string_password" in detect_secret_matches(local_real)
    red_local, cnt_local = redact_text(local_real)
    assert cnt_local >= 1 and "RealLookingPass99" not in red_local

    # 2. Presigned URL in a repo with clean env-loaded API keys MUST be redacted AND classified as presigned_url_signature
    #    (NOT hardcoded_secret_detected, so AP-04 is not blocked by an expired presigned screenshot URL)
    (tmp_path / "app.py").write_text(
        'import os\nKEY = os.environ.get("OPENAI_API_KEY")\n'
        'IMG = "https://s3.amazonaws.com/bucket/a.png?X-Amz-Credential=ASIA1234567890ABCDEF%2F2026%2Fus-east-1&X-Amz-Signature=abcdef0123456789abcdef0123456789&X-Amz-Security-Token=FwoGZXIvYXdzEFAKE1234567890TOKEN"\n',
        encoding="utf-8",
    )
    scan = scan_repository(tmp_path)
    all_tags = {t for f in scan.facts for t in f.control_tags}
    assert "presigned_url_signature" in all_tags
    assert "hardcoded_secret_detected" not in all_tags
    # Sensitive tokens must still be scrubbed
    for f in scan.facts:
        assert "FwoGZXIvYXdzEFAKE1234567890TOKEN" not in f.redacted_snippet
        assert "ASIA1234567890ABCDEF" not in f.redacted_snippet

    by_id = {q.id: q for q in match_questionnaire(load_questions(None), scan, offline=True)}
    assert by_id["AP-04"].status == "PATTERN_FOUND"


@pytest.mark.parametrize(
    ("raw_line", "forbidden_value"),
    [
        ('{"api_key": "json_secret_value_123456"}', "json_secret_value_123456"),
        ('OPENAI_API_KEY = "prefixed_secret_value_99"', "prefixed_secret_value_99"),
        ("password: yaml_plain_secret_value_42", "yaml_plain_secret_value_42"),
        ("aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
        ("Authorization: Basic YWRtaW46c3VwZXJzZWNyZXRwYXNz", "YWRtaW46c3VwZXJzZWNyZXRwYXNz"),
    ],
)
def test_a1_expanded_redactor_patterns(raw_line: str, forbidden_value: str) -> None:
    """A1: JSON keys, prefixed var names, YAML unquoted password, unquoted aws_secret_access_key, Basic auth."""
    redacted, count = redact_text(raw_line)
    assert count >= 1
    assert REDACTED_TOKEN in redacted
    assert forbidden_value not in redacted
    assert detect_secret_matches(raw_line)


def test_a1_connection_string_password_containing_at_sign_fully_redacted() -> None:
    raw = 'DB_URL = "postgresql://admin:Sup3rS3cretP@ss@db.internal:5432/prod"'
    redacted, count = redact_text(raw)
    assert count == 1
    assert "Sup3rS3cretP" not in redacted
    assert "@ss" not in redacted
    assert "postgresql://admin:****REDACTED****@db.internal:5432/prod" in redacted


def test_r2_a5_expanded_detection_and_broad_snippet_redaction(tmp_path: Path) -> None:
    """A-5 & D13: Expanded .env/URL/quoted/provider patterns + broad context-line snippet masking + placeholders preserved."""
    from aegis_prep.cli import main
    from aegis_prep.extractor import scan_repository

    # 1. All A-5 Layer 1 inputs MUST be detected AND redacted
    layer1_cases = [
        # .env format
        ("PASSWORD=hunter2", "hunter2"),
        ("API_KEY=plain_api_key_val_99", "plain_api_key_val_99"),
        ("SECRET_KEY=plain_secret_key_val_99", "plain_secret_key_val_99"),
        ("DB_PASS=plain_db_pass_val_99", "plain_db_pass_val_99"),
        ("GITHUB_TOKEN=plain_gh_tok_val_99", "plain_gh_tok_val_99"),
        ("STRIPE_KEY=plain_stripe_val_99", "plain_stripe_val_99"),
        ("DB_PASSWORD=p$ss{word}123", "p$ss{word}123"),
        ("PASSWORD=MySecretVal123;", "MySecretVal123;"),
        # Connection strings
        ("postgresql+psycopg2://app:Sup3rDriverPw@db.prod.internal:5432/app", "Sup3rDriverPw"),
        ("redis://:RedisAuthPw99@cache.prod.internal:6379/0", "RedisAuthPw99"),
        ("mssql://sa:MssqlProdPw99@sql.prod.internal:1433/db", "MssqlProdPw99"),
        ("https://admin:HttpBasicPw99@api.prod.internal/hook", "HttpBasicPw99"),
        ("postgresql://app:slash/pass/99@db.prod.internal/app", "slash/pass/99"),
        # Quoted assignments
        ('APP_SECRET = "app_secret_prod_99"', "app_secret_prod_99"),
        ('TOKEN = "raw_token_prod_99"', "raw_token_prod_99"),
        ('passphrase = "my_gpg_passphrase_99"', "my_gpg_passphrase_99"),
        ('DB_PWD = "my_db_pwd_val_99"', "my_db_pwd_val_99"),
        ('credentials = "cred_blob_val_99"', "cred_blob_val_99"),
        ('{"x-api-key": "header_api_key_val_99"}', "header_api_key_val_99"),
        # 6 new provider key patterns
        ("SG.abcdefghijklmnop.0123456789abcdef", "SG.abcdefghijklmnop.0123456789abcdef"),
        ("glpat-0123456789abcdefghij", "glpat-0123456789abcdefghij"),
        ("npm_0123456789abcdefghijklmnopqrst", "npm_0123456789abcdefghijklmnopqrst"),
        ("DefaultEndpointsProtocol=https;AccountName=a;AccountKey=YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo=;", "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo="),
        ("GOCSPX-0123456789abcdefghij", "GOCSPX-0123456789abcdefghij"),
        ("dop_v1_0123456789abcdef0123456789abcdef01234567", "dop_v1_0123456789abcdef0123456789abcdef01234567"),
    ]
    for raw_line, secret in layer1_cases:
        redacted, cnt = redact_text(raw_line)
        assert cnt >= 1, f"Failed to redact: {raw_line}"
        assert secret not in redacted, f"Secret leaked in: {redacted}"
        assert detect_secret_matches(raw_line), f"Failed to detect: {raw_line}"

    # 2. .env with PASSWORD=hunter2 emits hardcoded_secret_detected risk fact
    env_repo = tmp_path / "env_repo"
    env_repo.mkdir()
    (env_repo / ".env").write_text("PASSWORD=hunter2\n", encoding="utf-8")
    env_scan = scan_repository(env_repo)
    assert any("hardcoded_secret_detected" in f.control_tags for f in env_scan.facts)

    # 3. Context lines (+/-2 lines) around a finding in --include-snippets are masked by Layer 2
    ctx_repo = tmp_path / "ctx_repo"
    ctx_repo.mkdir()
    (ctx_repo / "cfg.py").write_text(
        'CUSTOM_AUTH_HEADER = "CtxSecretVal!@#"\n'
        'from fastapi.middleware.httpsredirect import HTTPSRedirectMiddleware\n'
        'app.add_middleware(HTTPSRedirectMiddleware)\n'
        'SHORT_PWD = "ab9!"\n',
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    rc = main(["scan", "--repo", str(ctx_repo), "--out", str(out_dir), "--include-snippets"])
    assert rc == 0
    html_out = (out_dir / "evidence_room_report.html").read_text(encoding="utf-8")
    json_out = (out_dir / "scan_facts.json").read_text(encoding="utf-8")
    assert "CtxSecretVal!@#" not in html_out
    assert "CtxSecretVal!@#" not in json_out
    assert "ab9!" not in html_out
    assert "ab9!" not in json_out
    assert "Code snippet (known secret patterns masked" in html_out

    # 4. Existing placeholders, doc URLs, numeric constants, and type annotations remain untouched
    for safe in (
        "PASSWORD=${DB_PASS}",
        "API_KEY={{VAULT_KEY}}",
        'api_key = "your_api_key_here"',
        '{"api-key": "your api key here"}',
        'password = "changeme"',
        "INPUT_COST_PER_TOKEN = 0.000005",
        'def reset(cls, token: "contextvars.Token[Span[Any] | None]") -> None:',
        "https://user:token@host/repo",
    ):
        red, cnt = redact_text(safe)
        assert cnt == 0 and red == safe, f"Over-redacted placeholder: {safe} -> {red}"


def test_r3_n1_source_unquoted_assignments_not_flagged_as_secrets(tmp_path: Path) -> None:
    """N-1: Unquoted assignments in .py/.js/.ts/.tf are code expressions, not hardcoded secrets; .env & quoted literals still detected."""
    from aegis_prep.cli import main
    from aegis_prep.extractor import scan_repository

    # 1. All 8 repro lines in app/config.py -> 0 risk facts and --fail-on risk exits 0
    repo = tmp_path / "py_exprs"
    (repo / "app").mkdir(parents=True)
    (repo / "app" / "config.py").write_text(
        "import os\n"
        "OPENAI_KEY = os.getenv('OPENAI_API_KEY')\n"
        "api_key = settings.api_key\n"
        "password = args.password\n"
        "password = user_input\n"
        "secret_key = generate_key\n"
        "passwd = getpass\n"
        "client_secret = creds.client_secret\n"
        "password = form.password.data\n"
        "password = password_hash\n",
        encoding="utf-8",
    )
    out_dir = tmp_path / "out_clean"
    rc = main(["scan", "--repo", str(repo), "--out", str(out_dir), "--fail-on", "risk"])
    assert rc == 0
    scan_clean = scan_repository(repo)
    assert not any("hardcoded_secret_detected" in f.control_tags for f in scan_clean.facts)

    # 2. .env with PASSWORD=hunter2 -> still detected
    env_repo = tmp_path / "env_real"
    env_repo.mkdir()
    (env_repo / ".env").write_text("PASSWORD=hunter2\n", encoding="utf-8")
    assert any("hardcoded_secret_detected" in f.control_tags for f in scan_repository(env_repo).facts)

    # 3. .py with quoted string literal password = "hunter2xx" -> still detected
    py_lit = tmp_path / "py_lit"
    py_lit.mkdir()
    (py_lit / "bad.py").write_text('password = "hunter2xx"\n', encoding="utf-8")
    assert any("hardcoded_secret_detected" in f.control_tags for f in scan_repository(py_lit).facts)

    # 4. Dockerfile ENV line with unquoted secret -> detected
    df_repo = tmp_path / "df_env"
    df_repo.mkdir()
    (df_repo / "Dockerfile").write_text("FROM python:3.12-slim\nENV DB_PASSWORD=DockerPlainSecret99\nUSER appuser\n", encoding="utf-8")
    assert any("hardcoded_secret_detected" in f.control_tags for f in scan_repository(df_repo).facts)


def test_r3_b9_single_line_json_pem_redacted_and_author_preserved() -> None:
    """B-9: Single-line GCP service-account JSON private_key body is fully redacted, while author/authority are preserved."""
    from aegis_prep.redactor import redact_snippet_line

    gcp_line = '  "private_key": "-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\\n-----END PRIVATE KEY-----\\n",'
    masked, cnt = redact_snippet_line(gcp_line)
    assert cnt >= 1
    assert "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC" not in masked
    assert "BEGIN PRIVATE KEY" not in masked
    assert "END PRIVATE KEY" not in masked
    assert REDACTED_TOKEN in masked

    # `author` and `authority` MUST NOT be masked by Layer 2 auth matching
    for safe_line in ('author = "Jane Doe"', 'authority = "https://idp.example.org"'):
        out, c = redact_snippet_line(safe_line)
        assert c == 0 and out == safe_line, f"Unexpectedly masked: {safe_line} -> {out}"


def test_r4_s7_default_output_redacts_secrets_in_metadata(tmp_path: Path) -> None:
    """S-7: Secrets inside metadata (Dockerfile tag/USER, TF log group/ssl_policy, MCP tool name) are redacted in default JSON & HTML."""
    from aegis_prep.cli import main

    tok = "ghp_" + "SyntheticSecretMetadataValue01234567"
    repo = tmp_path / "meta_leak_repo"
    repo.mkdir()
    (repo / "Dockerfile").write_text(
        f"FROM registry.example/app:1.0-{tok}\nUSER {tok}\n",
        encoding="utf-8",
    )
    (repo / "main.tf").write_text(
        f'resource "aws_cloudwatch_log_group" "app" {{\n  name = "/app/{tok}"\n  retention_in_days = 90\n}}\n',
        encoding="utf-8",
    )

    for flags, name in (([], "default"), (["--include-snippets", "--full-manifest"], "full")):
        out_dir = tmp_path / f"out_{name}"
        rc = main(["scan", "--repo", str(repo), "--out", str(out_dir), *flags])
        assert rc == 0
        json_text = (out_dir / "scan_facts.json").read_text(encoding="utf-8")
        html_text = (out_dir / "evidence_room_report.html").read_text(encoding="utf-8")
        assert tok not in json_text, f"Token leaked in scan_facts.json ({name})"
        assert tok not in html_text, f"Token leaked in HTML ({name})"


def test_r4_s8_multiline_pem_body_omitted_in_adjacent_snippets(tmp_path: Path) -> None:
    """S-8: Multi-line PEM private key body lines are omitted even when referenced by adjacent facts' context windows."""
    from aegis_prep.cli import main

    body_lines = [
        "MIIEowIBAAKCAQEASyntheticLineOne0000000000000000000000000000",
        "MIIEowIBAAKCAQEASyntheticLineTwo1111111111111111111111111111",
        "MIIEowIBAAKCAQEASyntheticLineThree22222222222222222222222222",
        "MIIEowIBAAKCAQEASyntheticLineFour333333333333333333333333333",
        "MIIEowIBAAKCAQEASyntheticLineFive444444444444444444444444444",
        "MIIEowIBAAKCAQEASyntheticLineSix5555555555555555555555555555",
    ]
    repo = tmp_path / "pem_snippet_repo"
    repo.mkdir()
    (repo / "Dockerfile").write_text(
        "FROM python:3.12.4-slim\n"
        "COPY <<EOF /root/.ssh/id_rsa\n"
        "-----BEGIN RSA PRIVATE KEY-----\n"
        + "\n".join(body_lines)
        + "\n-----END RSA PRIVATE KEY-----\n"
        "EOF\n",
        encoding="utf-8",
    )
    # Also test a fact whose +/-2 context window starts mid-way inside a PEM block
    (repo / "app.py").write_text(
        'KEY = """\n'
        "-----BEGIN PRIVATE KEY-----\n"
        + "\n".join(body_lines)
        + "\n-----END PRIVATE KEY-----\n"
        '"""\n'
        "from openai import OpenAI\n"
        "client = OpenAI()\n",
        encoding="utf-8",
    )

    out_dir = tmp_path / "out_pem"
    rc = main(["scan", "--repo", str(repo), "--out", str(out_dir), "--include-snippets"])
    assert rc == 0
    json_text = (out_dir / "scan_facts.json").read_text(encoding="utf-8")
    html_text = (out_dir / "evidence_room_report.html").read_text(encoding="utf-8")
    for bl in body_lines:
        assert bl not in json_text, f"PEM body line leaked in JSON: {bl}"
        assert bl not in html_text, f"PEM body line leaked in HTML: {bl}"


def test_r4_a10_snippet_redaction_env_fallbacks_cli_quotes_urls(tmp_path: Path) -> None:
    """A-10: --include-snippets masks env fallbacks, CLI flags, mixed quotes, URLs, and config/auth patterns."""
    from aegis_prep.cli import main
    from aegis_prep.redactor import redact_snippet_line

    secret = "SynVal9876543210Secret"
    repo = tmp_path / "a10_repo"
    repo.mkdir()
    (repo / "client.py").write_text(
        "import os\n"
        "from openai import OpenAI\n"
        f'client = OpenAI(api_key=os.getenv("OPENAI_API_KEY", "{secret}"))\n',
        encoding="utf-8",
    )
    (repo / "Dockerfile").write_text(
        "FROM python:3.12.4-slim\n"
        f"RUN curl -u admin:{secret} https://example.com/x\n"
        f"RUN PASSWORD={secret} ./install.sh\n",
        encoding="utf-8",
    )
    (repo / "client.ts").write_text(
        'import OpenAI from "openai";\n'
        f'const c = new OpenAI({{ apiKey: process.env.OPENAI_API_KEY || "{secret}" }});\n',
        encoding="utf-8",
    )
    (repo / "db.tf").write_text(
        'resource "aws_db_instance" "main" {\n'
        "  storage_encrypted = true\n"
        f'  password = "p\'{secret}"\n'
        "}\n",
        encoding="utf-8",
    )

    out_dir = tmp_path / "out_a10"
    rc = main(["scan", "--repo", str(repo), "--out", str(out_dir), "--include-snippets"])
    assert rc == 0
    json_text = (out_dir / "scan_facts.json").read_text(encoding="utf-8")
    html_text = (out_dir / "evidence_room_report.html").read_text(encoding="utf-8")
    assert secret not in json_text, "A-10 secret leaked into scan_facts.json"
    assert secret not in html_text, "A-10 secret leaked into HTML"

    # Unit checks for additional Layer 2 snippet patterns
    extra_lines = [
        f'const apiKey: string = `{secret}`;',
        f'def connect(password: str = "{secret}") -> None:',
        f'os.environ["API_SECRET"] = "{secret}"',
        f'requests.get(url, auth=("admin", "{secret}"))',
        f'docker login -u admin -p {secret} registry.example.com',
        f'curl -H "X-API-Key: {secret}" https://api.example.com',
        f'Server=db;Database=app;User Id=sa;Password={secret};Encrypt=True',
        f'https://storage.example.com/blob?sig={secret}&se=2027-01-01',
        f'https://{secret}@git.example.com/org/repo.git',
        f'https://hooks.slack.com/services/T00000000/B00000000/{secret}',
        f'//registry.npmjs.org/:_authToken={secret}',
        f'client-key-data: {secret}',
        f'machine api.example.com login bot password {secret}',
        f'WEBHOOK_SECRET=whsec_{secret}',
    ]
    for line in extra_lines:
        masked, cnt = redact_snippet_line(line)
        assert cnt >= 1 and secret not in masked, f"A-10 Layer 2 missed: {line} -> {masked}"

    # Config file line with #, (, ,, : masked to end of line
    env_masked, env_cnt = redact_snippet_line(f"DB_PASS=abc#def,ghi:jkl({secret})", is_config_file=True)
    assert env_cnt >= 1 and secret not in env_masked and "def,ghi:jkl" not in env_masked






